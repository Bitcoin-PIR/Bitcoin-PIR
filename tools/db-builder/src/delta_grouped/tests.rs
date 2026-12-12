use super::*;

fn txid(byte: u8) -> [u8; 32] {
    [byte; 32]
}

/// The same delta, with scripts and outpoints collected in the given orders.
fn delta(script_order: &[u8], reverse_outpoints: bool) -> HashMap<Vec<u8>, ScriptDelta> {
    let mut deltas = HashMap::new();
    for &script in script_order {
        let mut spent = vec![(txid(2), 300), (txid(2), 1), (txid(1), 7)];
        let mut new = vec![(txid(9), 0, 5_000), (txid(3), 2, 70_000), (txid(3), 1, 600)];
        if reverse_outpoints {
            spent.reverse();
            new.reverse();
        }
        deltas.insert(
            vec![script; 20],
            ScriptDelta {
                spent: spent
                    .into_iter()
                    .map(|(txid, vout)| SpentRef { txid, vout })
                    .collect(),
                new_utxos: new
                    .into_iter()
                    .map(|(txid, vout, amount)| NewUtxo { txid, vout, amount })
                    .collect(),
            },
        );
    }
    deltas
}

fn written(deltas: HashMap<Vec<u8>, ScriptDelta>) -> Vec<u8> {
    let mut out = Vec::new();
    write_grouped_delta(&mut out, deltas).unwrap();
    out
}

#[test]
fn the_file_does_not_depend_on_collection_order() {
    let file = written(delta(&[0x40, 0x07, 0xf0], false));
    assert_eq!(file, written(delta(&[0xf0, 0x40, 0x07], true)));

    let scripts = parse_grouped_delta(&file, 20).unwrap();
    let keys: Vec<u8> = scripts.iter().map(|s| file[s.key.start]).collect();
    assert_eq!(keys, [0x07, 0x40, 0xf0]);

    // One script: spent (1,7) (2,1) (2,300), then new (3,1,600) (3,2,70000) (9,0,5000).
    let mut body = vec![3];
    for (byte, vout) in [(1, &[7][..]), (2, &[1]), (2, &[0xac, 0x02])] {
        body.extend_from_slice(&txid(byte));
        body.extend_from_slice(vout);
    }
    body.push(3);
    for (byte, rest) in [
        (3, &[1, 0xd8, 0x04][..]),
        (3, &[2, 0xf0, 0xa2, 0x04]),
        (9, &[0, 0x88, 0x27]),
    ] {
        body.extend_from_slice(&txid(byte));
        body.extend_from_slice(rest);
    }
    for script in &scripts {
        assert_eq!(file[script.delta.clone()], body[..]);
    }
}

#[test]
fn an_empty_delta_is_a_header() {
    assert_eq!(written(HashMap::new()), [0, 0, 0, 0]);
}
