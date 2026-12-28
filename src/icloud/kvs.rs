//! Reads iCloud key-value stores (`NSUbiquitousKeyValueStore`) that are end-to-end encrypted, and the
//! pinned conversations Messages keeps in one.
//!
//! Every store is a zone in one CloudKit container, named after the store. Every key is a record in it.
//! Nothing here writes to a store, or creates a store or service key that is missing.

use std::{collections::{BTreeMap, HashMap}, io::Cursor, sync::Arc, time::{Duration, SystemTime}};

use cloudkit_proto::{Record, RecordZoneIdentifier, record, request_operation::header::{ContainerEnvironment, Database}};
use log::{info, warn};
use omnisette::AnisetteProvider;
use plist::Value;
use prost::Message;

use crate::{PushError, cloudkit::{CloudKitClient, CloudKitContainer, CloudKitOpenContainer, FetchRecordChangesOperation, NO_ASSETS, is_zone_missing, pcs_keys_for_record}, keychain::KeychainClient, pcs::{PCSEncryptor, PCSService}, util::DebugMutex};

const KVS_CONTAINER: CloudKitContainer = CloudKitContainer {
    database_type: Database::PrivateDb,
    bundleid: "com.apple.syncdefaultsd",
    containerid: "com.apple.KeyValueService.EndToEndEncrypted",
    env: ContainerEnvironment::Production,
};

pub const KVS_SERVICE: PCSService = PCSService {
    name: "com.apple.KeyValueService.EndToEndEncrypted",
    view_hint: "Manatee",
    zone: "Manatee",
    r#type: 77,
    keychain_type: 77,
    v2: true,
    global_record: true,
};

const KVS_RECORD_TYPE: &str = "EncryptedKeyValue";

const PINS_STORE: &str = "com.apple.messages.pinning";
const PINS_KEY: &str = "pD";
// newest layout of the pins this understands. Messages also ignores anything newer than it knows.
const PINS_VERSION: i64 = 2;

#[derive(Clone, Debug, PartialEq)]
pub struct KvsEntry {
    pub value: Value,
    pub modified: Option<SystemTime>,
}

#[derive(Clone, Debug, PartialEq)]
struct Unreadable {
    // None if not even the key could be read
    key: Option<String>,
    modified: Option<SystemTime>,
}

#[derive(Clone, Debug, Default)]
pub struct KvsStore {
    entries: HashMap<String, KvsEntry>,
    unreadable: Vec<Unreadable>,
}

impl KvsStore {
    // Later changes win, like on Apple's devices. Records are named by UUID, so two devices adding a key at once leave two for it.
    fn new(records: impl IntoIterator<Item = Result<(String, KvsEntry), Unreadable>>) -> Self {
        let mut store = Self::default();
        for record in records {
            match record {
                Ok((key, entry)) => {
                    if store.entries.get(&key).map(|existing| existing.modified < entry.modified).unwrap_or(true) {
                        store.entries.insert(key, entry);
                    }
                },
                Err(unreadable) => store.unreadable.push(unreadable),
            }
        }
        store
    }

    /// `None` only if the store has no such key. An error if there may be a newer value than the one we can read.
    pub fn get(&self, key: &str) -> Result<Option<&KvsEntry>, PushError> {
        let entry = self.entries.get(key);
        let outdated = self.unreadable.iter()
            .filter(|u| u.key.as_deref().map(|k| k == key).unwrap_or(true))
            .any(|u| entry.map(|e| u.modified >= e.modified).unwrap_or(true));
        if outdated {
            return Err(PushError::KvsUnreadable(key.to_string()))
        }
        Ok(entry)
    }

    /// Everything that could be read.
    pub fn entries(&self) -> &HashMap<String, KvsEntry> {
        &self.entries
    }
}

pub struct KvsClient<P: AnisetteProvider> {
    container: DebugMutex<Option<Arc<CloudKitOpenContainer<'static, P>>>>,
    client: Arc<CloudKitClient<P>>,
    keychain: Arc<KeychainClient<P>>,
}

impl<P: AnisetteProvider> KvsClient<P> {
    pub fn new(client: Arc<CloudKitClient<P>>, keychain: Arc<KeychainClient<P>>) -> Self {
        Self { container: DebugMutex::new(None), client, keychain }
    }

    pub async fn get_container(&self) -> Result<Arc<CloudKitOpenContainer<'static, P>>, PushError> {
        let mut locked = self.container.lock().await;
        if let Some(container) = &*locked {
            return Ok(container.clone())
        }
        let container = Arc::new(KVS_CONTAINER.init(self.client.clone()).await?);
        *locked = Some(container.clone());
        Ok(container)
    }

    /// `None` if the account has no such store.
    pub async fn fetch(&self, store: &str) -> Result<Option<KvsStore>, PushError> {
        let container = self.get_container().await?;
        let zone = container.private_zone(store.to_string());

        let mut result = self.fetch_records(&container, &zone, false).await;
        if matches!(result, Err(PushError::PCSRecordKeyMissing)) {
            // the zone's keys may have been rolled since we cached them
            container.clear_cache_zone_encryption_config(&zone).await;
            result = self.fetch_records(&container, &zone, true).await;
        }
        match result {
            Err(e) if is_zone_missing(&e) => {
                info!("No key-value store {store}");
                container.clear_cache_zone_encryption_config(&zone).await;
                Ok(None)
            },
            result => result.map(Some),
        }
    }

    async fn fetch_records(&self, container: &CloudKitOpenContainer<'static, P>, zone: &RecordZoneIdentifier, skip_missing_keys: bool) -> Result<KvsStore, PushError> {
        let keys = container.get_existing_zone_encryption_config(zone, &self.keychain, &KVS_SERVICE).await?;
        let (_, changes, _) = FetchRecordChangesOperation::do_sync(container, &[(zone.clone(), None)], &NO_ASSETS).await?.remove(0);

        // a record can show up more than once, the last one counts
        let mut records = BTreeMap::new();
        for change in changes {
            let Some(id) = change.identifier.as_ref().and_then(|i| i.value.as_ref()).map(|v| v.name().to_string()) else { continue };
            records.insert(id, change.record);
        }

        let mut entries = vec![];
        for (id, record) in records {
            let Some(record) = record.filter(is_kvs_record) else { continue };
            if !can_have_keys(&record) {
                warn!("Key-value record {id} is incomplete");
                entries.push(Err(Unreadable { key: None, modified: modified(&record) }));
                continue
            }
            entries.push(match pcs_keys_for_record(&record, &keys) {
                Ok(encryptor) => decode_record(&record, &encryptor),
                Err(PushError::PCSRecordKeyMissing) if !skip_missing_keys => return Err(PushError::PCSRecordKeyMissing),
                Err(e) => {
                    warn!("No key for key-value record {id}: {e}");
                    Err(Unreadable { key: None, modified: modified(&record) })
                },
            });
        }
        Ok(KvsStore::new(entries))
    }

    /// The conversations pinned in Messages, as last changed on any of the user's devices. `None` if they were never
    /// synced. Pins we can't read or don't understand are an error, so they aren't mistaken for no pins.
    pub async fn fetch_pinned_conversations(&self) -> Result<Option<PinnedConversations>, PushError> {
        let Some(store) = self.fetch(PINS_STORE).await? else { return Ok(None) };
        let Some(entry) = store.get(PINS_KEY)? else { return Ok(None) };
        PinnedConversations::from_value(&entry.value).map(Some).ok_or(PushError::KvsUnreadable(PINS_KEY.to_string()))
    }
}

// a store also holds a "syncAnchor" record of another type
fn is_kvs_record(record: &Record) -> bool {
    record.r#type.as_ref().map(|t| t.name()) == Some(KVS_RECORD_TYPE)
}

// what pcs_keys_for_record and decrypting rely on
fn can_have_keys(record: &Record) -> bool {
    record.record_identifier.as_ref().map(|i| i.value.is_some() && i.zone_identifier.as_ref().map(|z| z.value.is_some()).unwrap_or(false)).unwrap_or(false)
        && (record.protection_info.is_some() || record.pcs_key.is_some())
}

fn field<'t>(record: &'t Record, name: &str) -> Option<&'t record::field::Value> {
    record.record_field.iter()
        .find(|f| f.identifier.as_ref().map(|i| i.name()) == Some(name))
        .and_then(|f| f.value.as_ref())
}

fn modified(record: &Record) -> Option<SystemTime> {
    let time = field(record, "valueModificationDate")?.date_value.as_ref()?.time?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::try_from_secs_f64(time + 978307200f64).ok()?) // apple epoch
}

fn decode_record(record: &Record, encryptor: &PCSEncryptor) -> Result<(String, KvsEntry), Unreadable> {
    let modified = modified(record);
    let decrypt = |name: &str| {
        let data = field(record, name)?.bytes_value.as_ref()?;
        encryptor.try_decrypt_data(data, name).inspect_err(|e| warn!("Can't decrypt {name} of a key-value record: {e}")).ok()
    };

    let key = decrypt("key").and_then(|data| record::field::EncryptedValue::decode(&data[..]).ok()).and_then(|v| v.string_value)
        .ok_or(Unreadable { key: None, modified })?;
    // Values over 100 KB are in an asset, valueDataAsset, instead. Those are not supported and count as unreadable.
    match decrypt("valueData").and_then(|data| Value::from_reader(Cursor::new(data)).ok()) {
        Some(value) => Ok((key, KvsEntry { value, modified })),
        None => Err(Unreadable { key: Some(key), modified }),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PinnedConversations {
    pub modified: SystemTime,
    /// In the order they are shown.
    pub pins: Vec<PinnedConversation>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PinnedConversation {
    /// For one person, the chat identifier (their phone number or email address). For an iMessage group, its group id.
    /// For an SMS group, the hex SHA-1 of its participants, sorted and joined with commas.
    pub id: String,
    /// For a group, the id it was created with.
    pub original_group_id: Option<String>,
}

impl PinnedConversations {
    fn from_value(value: &Value) -> Option<Self> {
        let dict = value.as_dictionary()?;
        if dict.get("pV")?.as_signed_integer()? > PINS_VERSION { return None }
        let metadata = dict.get("pZ").and_then(|v| v.as_dictionary());

        Some(Self {
            modified: dict.get("pT")?.as_date()?.into(),
            pins: dict.get("pP")?.as_array()?.iter().map(|pin| {
                let id = pin.as_string()?.to_string();
                let original_group_id = metadata.and_then(|m| m.get(&id)?.as_dictionary()?.get("o")?.as_string()).map(|s| s.to_string());
                Some(PinnedConversation { id, original_group_id })
            }).collect::<Option<Vec<_>>>()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Dictionary;
    use cloudkit_proto::{CloudKitEncryptedValue, CloudKitValue};
    use crate::{cloudkit::record_identifier, pcs::PCSKey};

    fn encryptor(key: PCSKey) -> PCSEncryptor {
        PCSEncryptor { keys: vec![key], record_id: record_identifier(RecordZoneIdentifier {
            value: Some(cloudkit_proto::Identifier { name: Some(PINS_STORE.to_string()), r#type: None }),
            owner_identifier: None,
            environment: None,
        }, "KeyValue:0B0C2F0E-0000-4000-8000-000000000001") }
    }

    fn field(name: &str, value: Option<record::field::Value>) -> record::Field {
        record::Field { identifier: Some(record::field::Identifier { name: Some(name.to_string()) }), value }
    }

    fn time(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn record(encryptor: &PCSEncryptor, value: &Value) -> Record {
        let mut data = vec![];
        value.to_writer_binary(&mut data).unwrap(); // plist_to_bin can't write dates past the year 9999
        Record {
            record_identifier: Some(encryptor.record_id.clone()),
            r#type: Some(record::Type { name: Some(KVS_RECORD_TYPE.to_string()) }),
            pcs_key: Some(vec![1, 2, 3, 4]),
            record_field: vec![
                field("key", PINS_KEY.to_string().to_value_encrypted(encryptor, "key")),
                field("valueData", data.to_value_encrypted(encryptor, "valueData")),
                field("valueModificationDate", time(1_800_000_000).to_value()),
            ],
            ..Default::default()
        }
    }

    fn pins_value(version: i64) -> Value {
        Value::Dictionary(Dictionary::from_iter([
            ("pV", Value::Integer(version.into())),
            ("pR", Value::Integer(2.into())),
            ("pT", Value::Date(time(1_800_000_000).into())),
            ("pU", Value::String("contextMenu".to_string())),
            ("pP", Value::Array(vec![Value::String("+15555550100".to_string()), Value::String("group-now".to_string())])),
            ("pZ", Value::Dictionary(Dictionary::from_iter([
                ("group-now", Value::Dictionary(Dictionary::from_iter([("o", Value::String("group-first".to_string()))]))),
            ]))),
        ]))
    }

    fn without(key: &str) -> Value {
        let mut dict = pins_value(2).into_dictionary().unwrap();
        dict.remove(key);
        Value::Dictionary(dict)
    }

    #[test]
    fn reads_an_encrypted_record() {
        let encryptor = encryptor(PCSKey::random());
        let (key, entry) = decode_record(&record(&encryptor, &pins_value(2)), &encryptor).unwrap();
        assert_eq!(key, PINS_KEY);
        assert_eq!(entry.modified, Some(time(1_800_000_000)));

        let pins = PinnedConversations::from_value(&entry.value).unwrap();
        assert_eq!(pins.modified, time(1_800_000_000));
        assert_eq!(pins.pins, vec![
            PinnedConversation { id: "+15555550100".to_string(), original_group_id: None },
            PinnedConversation { id: "group-now".to_string(), original_group_id: Some("group-first".to_string()) },
        ]);
    }

    #[test]
    fn bad_records_are_errors_not_panics() {
        let encryptor_a = encryptor(PCSKey::random());
        let good = record(&encryptor_a, &pins_value(2));
        let unknown = Err(Unreadable { key: None, modified: Some(time(1_800_000_000)) });
        let known = Err(Unreadable { key: Some(PINS_KEY.to_string()), modified: Some(time(1_800_000_000)) });
        assert_eq!(decode_record(&good, &encryptor(PCSKey::random())), unknown);

        for (idx, result) in [(0, &unknown), (1, &known)] {
            let with_bytes = |bytes: Vec<u8>| {
                let mut bad = good.clone();
                bad.record_field[idx].value.as_mut().unwrap().bytes_value = Some(bytes);
                decode_record(&bad, &encryptor_a)
            };
            let bytes = good.record_field[idx].value.as_ref().unwrap().bytes_value.clone().unwrap();
            for len in 0..bytes.len() {
                assert_eq!(&with_bytes(bytes[..len].to_vec()), result, "field {idx} cut to {len}");
            }
            for at in 0..bytes.len() {
                let mut changed = bytes.clone();
                changed[at] ^= 0xff;
                assert_eq!(&with_bytes(changed), result, "field {idx} changed at {at}");
            }
        }

        let mut bad = good.clone();
        bad.record_field.remove(0);
        assert_eq!(decode_record(&bad, &encryptor_a), unknown);
        let mut bad = good.clone();
        bad.record_field[1] = field("valueData", vec![0xffu8, 0xfe, 0x00].to_value_encrypted(&encryptor_a, "valueData"));
        assert_eq!(decode_record(&bad, &encryptor_a), known);
        let mut bad = good.clone();
        bad.record_field[1] = field("valueDataAsset", Some(Default::default()));
        assert_eq!(decode_record(&bad, &encryptor_a), known);
        for odd in [None, Some(f64::NAN), Some(f64::INFINITY), Some(f64::MAX), Some(-1e300)] {
            let mut bad = good.clone();
            bad.record_field[2].value.as_mut().unwrap().date_value = Some(cloudkit_proto::Date { time: odd });
            assert_eq!(decode_record(&bad, &encryptor_a).unwrap().1.modified, None);
        }
    }

    #[test]
    fn other_records_are_left_alone() {
        let good = record(&encryptor(PCSKey::random()), &pins_value(2));
        assert!(is_kvs_record(&good) && can_have_keys(&good));
        assert!(!can_have_keys(&Record { pcs_key: None, ..good.clone() }));
        assert!(!can_have_keys(&Record { record_identifier: None, ..good.clone() }));
        assert!(!can_have_keys(&Record { record_identifier: Some(Default::default()), ..good.clone() }));
        assert!(!is_kvs_record(&Record { r#type: Some(record::Type { name: Some("KVSSyncAnchorRecord".to_string()) }), ..good.clone() }));
        assert!(!is_kvs_record(&Record { r#type: None, ..good }));
    }

    #[test]
    fn dates_far_away_do_no_harm() {
        let encryptor = encryptor(PCSKey::random());
        for secs in [253_402_300_799u64, 253_402_300_800, 300_000_000_000] { // around the year 10000
            let mut dict = pins_value(2).into_dictionary().unwrap();
            dict.insert("pT".to_string(), Value::Date(time(secs).into()));
            let (_, entry) = decode_record(&record(&encryptor, &Value::Dictionary(dict)), &encryptor).unwrap();
            assert_eq!(PinnedConversations::from_value(&entry.value).unwrap().modified, time(secs));
        }
    }

    #[test]
    fn finds_the_right_key_among_many() {
        let key = PCSKey::random();
        let good = record(&encryptor(key.clone()), &pins_value(2));
        let mut many = encryptor(PCSKey::random());
        many.keys.extend((0..20).map(|_| PCSKey::random()));
        many.keys.push(key);
        assert!(decode_record(&good, &many).is_ok());
    }

    #[test]
    fn newest_record_of_a_key_wins() {
        let entry = |value: i64, modified: Option<u64>| Ok(("a".to_string(), KvsEntry { value: Value::Integer(value.into()), modified: modified.map(time) }));
        for entries in [vec![entry(1, Some(5)), entry(2, Some(9)), entry(3, None)], vec![entry(3, None), entry(2, Some(9)), entry(1, Some(5))]] {
            assert_eq!(KvsStore::new(entries).get("a").unwrap().unwrap().value, Value::Integer(2.into()));
        }
    }

    #[test]
    fn unreadable_is_not_missing() {
        let entry = |modified: u64| Ok(("a".to_string(), KvsEntry { value: Value::Boolean(true), modified: Some(time(modified)) }));
        let unreadable = |key: Option<&str>, modified: Option<u64>| Err(Unreadable { key: key.map(|k| k.to_string()), modified: modified.map(time) });

        assert_eq!(KvsStore::new([]).get("a").unwrap(), None);
        assert_eq!(KvsStore::new([unreadable(Some("b"), Some(9))]).get("a").unwrap(), None);
        for key in [Some("a"), None] {
            assert!(matches!(KvsStore::new([unreadable(key, None)]).get("a"), Err(PushError::KvsUnreadable(_))));
            assert!(KvsStore::new([entry(5), unreadable(key, Some(9))]).get("a").is_err());
            // something older that we can't read doesn't matter
            assert!(KvsStore::new([entry(5), unreadable(key, Some(4))]).get("a").unwrap().is_some());
            assert!(KvsStore::new([entry(5), unreadable(key, None)]).get("a").unwrap().is_some());
        }
    }

    #[test]
    fn only_known_pin_layouts_are_read() {
        assert!(PinnedConversations::from_value(&pins_value(1)).is_some());
        assert!(PinnedConversations::from_value(&pins_value(3)).is_none());
        for key in ["pV", "pT", "pP"] {
            assert!(PinnedConversations::from_value(&without(key)).is_none(), "{key} is required");
        }
        for key in ["pR", "pU", "pZ"] {
            assert!(PinnedConversations::from_value(&without(key)).is_some(), "{key} is optional");
        }
        assert!(PinnedConversations::from_value(&Value::Boolean(true)).is_none());

        let mut dict = pins_value(2).into_dictionary().unwrap();
        dict.insert("pP".to_string(), Value::Array(vec![]));
        assert_eq!(PinnedConversations::from_value(&Value::Dictionary(dict.clone())).unwrap().pins, vec![]);
        dict.insert("pP".to_string(), Value::Array(vec![Value::Integer(1.into())]));
        assert!(PinnedConversations::from_value(&Value::Dictionary(dict)).is_none());
    }

    #[test]
    fn recognizes_a_missing_zone() {
        let error = |code: i32| PushError::CloudKitError(cloudkit_proto::response_operation::Result {
            error: Some(cloudkit_proto::response_operation::result::Error {
                client_error: Some(cloudkit_proto::response_operation::result::error::Client { r#type: Some(code) }),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(is_zone_missing(&error(48)) && is_zone_missing(&error(59)));
        assert!(!is_zone_missing(&error(1)) && !is_zone_missing(&PushError::NotInClique));
    }
}
