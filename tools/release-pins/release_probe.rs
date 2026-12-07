// Compare public production APIs on public test inputs across Bonsai revisions.
//
// release_matrix.py prepends a header that imports the revision's crate as `zpq` and defines
// `key(mode, first, second, pk_seed)` with that revision's key-generation API.
use std::{
    env, fs,
    io::{self, BufRead},
    path::Path,
};
use zpq::{verify, KeyMode};

fn emit(dir: &Path) {
    for family in 0..2u8 {
        for (profile, mode) in [(0, KeyMode::Regular), (1, KeyMode::Custody)] {
            // The same (profile, family) inputs at each revision model seed restoration.
            let id = 2 * family + profile;
            let seed = |role: u8| -> [u8; 20] { std::array::from_fn(|i| 50 * id + 7 * role + i as u8) };
            let key = key(mode, seed(0), seed(1), seed(2));
            fs::write(dir.join(format!("k{id}.pk")), key.public_key()).unwrap();
            for (index, message) in [
                b"Bonsai compatibility, public message A".to_vec(),
                (0..251u8).collect::<Vec<_>>(),
            ]
            .iter()
            .enumerate()
            {
                let sig = key.sign(message);
                assert!(verify(&key.public_key(), message, &sig));
                fs::write(dir.join(format!("m{index}.msg")), message).unwrap();
                fs::write(dir.join(format!("k{id}m{index}.sig")), sig.as_slice()).unwrap();
            }
        }
    }
}

fn main() {
    if let Some(path) = env::args_os().nth(1) {
        emit(Path::new(&path));
        return;
    }
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line
            .split('\t')
            .map(|path| fs::read(path).unwrap())
            .collect();
        assert_eq!(fields.len(), 3);
        println!("{}", u8::from(verify(&fields[0], &fields[1], &fields[2])));
    }
}
