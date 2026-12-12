use harmonypir::prp::hoang::HoangPrp;
use harmonypir::prp::Prp;
#[cfg(feature = "fastprp")]
use harmonypir::prp::{fast::FastPrpWrapper, BatchPrp};
use harmonypir::remote::{
    derive_group_key_256, PrpBackend, RemoteClient, RemoteRequest, PRP_FASTPRP_256, PRP_HMR12_256,
};

fn sample_db(n: usize, w: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|row| {
            (0..w)
                .map(|col| (row as u8).wrapping_mul(37).wrapping_add(col as u8))
                .collect()
        })
        .collect()
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= *s;
    }
}

fn build_server_hints_for_remote(
    db: &[Vec<u8>],
    n: u32,
    t: u32,
    m: u32,
    key: &[u8; 32],
    group_id: u32,
    backend: PrpBackend,
) -> Vec<u8> {
    let w = db[0].len();
    let derived = derive_group_key_256(key, group_id).unwrap();
    let domain = 2 * n as usize;
    let r = harmonypir::remote::compute_rounds(n);
    let prp: Box<dyn Prp> = match backend {
        PrpBackend::Hmr12Aes256 => Box::new(HoangPrp::new_256(domain, r, &derived)),
        #[cfg(feature = "fastprp")]
        PrpBackend::FastPrpAes256 => Box::new(FastPrpWrapper::new_256(&derived, domain)),
        other => panic!("unexpected backend in test: {other:?}"),
    };
    let mut hints = vec![vec![0u8; w]; m as usize];
    for (idx, row) in db.iter().enumerate() {
        let seg = prp.forward(idx) / (t as usize);
        xor_into(&mut hints[seg], row);
    }
    hints.into_iter().flatten().collect()
}

fn mock_query_response(req: &RemoteRequest, db: &[Vec<u8>], w: usize) -> Vec<u8> {
    let zero = vec![0u8; w];
    req.as_bytes()
        .chunks_exact(4)
        .flat_map(|c| {
            let idx = u32::from_le_bytes(c.try_into().unwrap()) as usize;
            db.get(idx).unwrap_or(&zero).iter().copied()
        })
        .collect()
}

#[test]
fn hoang_prp_aes256_bijection_4way_and_key_sensitivity() {
    let key1 = [0x42u8; 32];
    let mut key2 = [0x42u8; 32];
    key2[31] ^= 0x01;

    for domain in [64usize, 100usize] {
        let r = 48;
        let prp1 = HoangPrp::new_256(domain, r, &key1);
        let prp2 = HoangPrp::new_256(domain, r, &key2);

        let out1: Vec<usize> = (0..domain).map(|x| prp1.forward(x)).collect();
        let out2: Vec<usize> = (0..domain).map(|x| prp2.forward(x)).collect();
        assert_ne!(out1, out2);

        let mut sorted = out1.clone();
        sorted.sort();
        assert_eq!(sorted, (0..domain).collect::<Vec<_>>());

        for (x, &y) in out1.iter().enumerate() {
            assert_eq!(prp1.inverse(y), x);
        }

        for base in (0..domain).step_by(4) {
            let xs = [
                base,
                (base + 1).min(domain - 1),
                (base + 2).min(domain - 1),
                (base + 3).min(domain - 1),
            ];
            let ys = prp1.forward_4(xs);
            for (&x, &y) in xs.iter().zip(&ys) {
                assert_eq!(y, prp1.forward(x));
            }
            assert_eq!(prp1.inverse_4(ys), xs);
        }
    }
}

#[cfg(feature = "fastprp")]
#[test]
fn fastprp_wrapper_aes256_bijection_cache_and_group_key_sensitivity() {
    let key1 = [0x24u8; 32];
    let mut key2 = [0x24u8; 32];
    key2[31] ^= 0x80;
    let domain = 256;

    let g1 = FastPrpWrapper::with_group_256(&key1, 0, domain);
    let g2 = FastPrpWrapper::with_group_256(&key2, 0, domain);
    assert_ne!(g1.batch_forward(), g2.batch_forward());

    let p1 = FastPrpWrapper::new_256(&key1, domain);
    let batch = p1.batch_forward();
    let mut sorted = batch.clone();
    sorted.sort();
    assert_eq!(sorted, (0..domain).collect::<Vec<_>>());

    let restored = FastPrpWrapper::from_cache_256(&key1, domain, &p1.save_cache());
    for (x, &expected) in batch.iter().enumerate() {
        let y = p1.forward(x);
        assert_eq!(y, expected);
        assert_eq!(restored.forward(x), y);
        assert_eq!(restored.inverse(y), x);
    }
}

#[test]
fn remote_client_aes256_backends_end_to_end_and_validation() {
    assert_eq!(PRP_HMR12_256, 3);
    assert_eq!(PRP_FASTPRP_256, 4);

    let key = [0x7bu8; 32];
    let short_key = [0x7bu8; 16];
    assert!(derive_group_key_256(&short_key, 0).is_err());

    let mut backends = vec![PrpBackend::Hmr12Aes256];
    #[cfg(feature = "fastprp")]
    backends.push(PrpBackend::FastPrpAes256);

    for backend in backends {
        assert!(backend.is_256());
        assert_eq!(backend.key_len(), 32);
        assert!(RemoteClient::new_with_backend(64, 12, 8, &short_key, 3, backend).is_err());

        let db = sample_db(64, 12);
        let mut client = RemoteClient::new_with_backend(64, 12, 8, &key, 3, backend).unwrap();
        let flat_hints = build_server_hints_for_remote(
            &db,
            client.padded_n(),
            client.segment_size(),
            client.segment_count(),
            &key,
            3,
            backend,
        );
        client.load_hints(&flat_hints).unwrap();

        for q in [0, 17, 17, 41] {
            let req = client.build_request(q).unwrap();
            let resp = mock_query_response(&req, &db, 12);
            assert_eq!(client.process_response(&resp).unwrap(), db[q as usize]);
        }

        let state = client.serialize_legacy_state().unwrap();
        assert!(RemoteClient::deserialize_legacy_state(&state, &short_key, 3).is_err());
        let mut restored = RemoteClient::deserialize_legacy_state(&state, &key, 3).unwrap();
        assert_eq!(restored.backend(), backend);

        let req_after = restored.build_request(55).unwrap();
        let resp_after = mock_query_response(&req_after, &db, 12);
        assert_eq!(restored.process_response(&resp_after).unwrap(), db[55]);
    }
}
