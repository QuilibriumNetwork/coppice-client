use coppice::*;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn announcement_encoding_is_canonical(group in any::<Id>(), publication in any::<Id>(), bytes in 1u32..=8*1024*1024) {
        let value=Announcement{group,publication,bytes};
        let encoded=value.to_bytes();
        prop_assert_eq!(encoded.len(),68);
        prop_assert_eq!(Announcement::from_bytes(&encoded).unwrap(),value);
        let mut extra=encoded;
        extra.push(0);
        prop_assert!(Announcement::from_bytes(&extra).is_err());
    }
    #[test]
    fn arbitrary_untrusted_frames_never_panic(input in prop::collection::vec(any::<u8>(),0..8192)) {
        let _=Publication::from_bytes(&input);
        let _=ReplicaChunk::from_bytes(&input);
        let _=Announcement::from_bytes(&input);
        let _=Outbound::from_bytes(&input);
        let _=InventoryWork::from_private_bytes(&input);
        #[cfg(feature="fuzzing")]
        coppice::fuzzing::decode(&input);
    }
}
