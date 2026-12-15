use super::*;

// A single synthetic domain is the v1 trie for "test.example"; bits use the upstream
// LSB-first label bitmap in big-endian u64 slots. IP samples use an IPv4-mapped range.
fn sample(set: RuleSet, seed: u8) -> Result<Vec<u8>> {
    let ip = set.behavior() == "ipcidr";
    let mut bytes = b"MRS\x01".to_vec();
    bytes.push(u8::from(ip));
    bytes.extend_from_slice(&1_i64.to_be_bytes());
    bytes.extend_from_slice(&0_i64.to_be_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&1_i64.to_be_bytes());
    if ip {
        let base = std::net::Ipv4Addr::new(192, 0, 2, seed)
            .to_ipv6_mapped()
            .octets();
        bytes.extend_from_slice(&base);
        bytes.extend_from_slice(&base);
    } else {
        let labels = b"elpmaxe.tset";
        let length = labels.len();
        bytes.extend_from_slice(&(1_u64 << length).to_be_bytes());
        bytes.extend_from_slice(&1_i64.to_be_bytes());
        let mut bitmap = 1_u64 << (length * 2);
        for nibble in 0..length {
            bitmap |= 1 << (2 * nibble + 1);
        }
        bytes.extend_from_slice(&bitmap.to_be_bytes());
        bytes.extend_from_slice(&(length as i64).to_be_bytes());
        bytes.extend_from_slice(labels);
    }
    Ok(zstd::stream::encode_all(bytes.as_slice(), 1)?)
}

fn candidate(seed: u8) -> Result<Vec<Candidate>> {
    RuleSet::ALL
        .into_iter()
        .map(|set| {
            let bytes = sample(set, seed)?;
            Ok((set, sha256(&bytes), bytes))
        })
        .collect()
}

struct Temp(PathBuf);

impl Temp {
    fn new() -> Result<Self> {
        let root = std::env::temp_dir().join(format!("ftlnav-rule-test-{}", Uuid::new_v4()));
        private_dir(&root)?;
        Ok(Self(root))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn validated_versions_publish_atomically_and_failures_keep_lkg() -> Result<()> {
    let Temp(root) = &Temp::new()?;
    let first = verify_and_publish(root, OPERATOR_SOURCE, candidate(42)?)?;
    assert_eq!(current(root)?, Some(first.clone()));
    assert_eq!(read(root, RuleSet::CnIp).await?, sample(RuleSet::CnIp, 42)?);
    let mut damaged = candidate(43)?;
    // Even a blessed hash cannot turn a different behavior into the declared set.
    damaged[4].2 = sample(RuleSet::CnIp, 43)?;
    damaged[4].1 = sha256(&damaged[4].2);
    assert!(verify_and_publish(root, OPERATOR_SOURCE, damaged).is_err());
    assert_eq!(current(root)?, Some(first.clone()));
    let second = verify_and_publish(root, OPERATOR_SOURCE, candidate(43)?)?;
    assert_ne!(second.id, first.id);
    assert_eq!(current(root)?, Some(second));
    assert_eq!(read(root, RuleSet::CnIp).await?, sample(RuleSet::CnIp, 43)?);
    Ok(())
}

#[test]
fn malformed_mrs_is_rejected() -> Result<()> {
    let good = sample(RuleSet::PrivateIp, 44)?;
    assert!(validate_mrs(RuleSet::PrivateIp, &good[..good.len() - 4]).is_err());
    assert!(validate_mrs(RuleSet::PrivateDomain, &good).is_err());
    let mut bytes = zstd::stream::decode_all(good.as_slice())?;
    bytes[22..30].copy_from_slice(&i64::MAX.to_be_bytes());
    assert!(
        validate_mrs(
            RuleSet::PrivateIp,
            &zstd::stream::encode_all(bytes.as_slice(), 1)?
        )
        .is_err()
    );
    Ok(())
}
