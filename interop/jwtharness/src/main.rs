use jwt_simple::prelude::*;
use std::env;

fn hexd(s: &str) -> Vec<u8> { hex::decode(s.trim()).expect("hex") }

fn main() {
    let a: Vec<String> = env::args().collect();
    match a[1].as_str() {
        "gen" => {
            let kp = FNDSA512KeyPair::generate();
            println!("{}", serde_json::json!({"sk": hex::encode(kp.to_bytes()), "pk": hex::encode(kp.public_key().to_bytes())}));
        }
        // sign <skhex> <kid|-> <valid_secs> <custom_json>
        "sign" => {
            let mut kp = FNDSA512KeyPair::from_bytes(&hexd(&a[2])).expect("sk import");
            if a[3] != "-" { kp = kp.with_key_id(&a[3]); }
            let secs: u64 = a[4].parse().unwrap();
            let custom: serde_json::Value = serde_json::from_str(&a[5]).unwrap();
            let claims = Claims::with_custom_claims(custom, Duration::from_secs(secs)).with_subject("interop");
            println!("{}", kp.sign(claims).expect("sign"));
        }
        // verify <pkhex> <token>
        "verify" => {
            let pk = match FNDSA512PublicKey::from_bytes(&hexd(&a[2])) { Ok(p) => p, Err(e) => { println!("ERR pk {e}"); return; } };
            match pk.verify_token::<serde_json::Value>(&a[3], None) {
                Ok(c) => println!("OK {}", serde_json::to_string(&c.custom).unwrap()),
                Err(e) => println!("ERR {e}"),
            }
        }
        "pubof" => {
            let kp = FNDSA512KeyPair::from_bytes(&hexd(&a[2])).expect("sk import");
            println!("{}", hex::encode(kp.public_key().to_bytes()));
        }
        "uovsizes" => {
            let kp = UOVIsKeyPair::generate();
            let t = kp.sign(Claims::create(Duration::from_hours(1))).unwrap();
            let sig = t.rsplit('.').next().unwrap();
            println!("uov-is sk={} pk={} sig_b64url_chars={} token_len={}", kp.to_bytes().len(), kp.public_key().to_bytes().len(), sig.len(), t.len());
            let f = FNDSA512KeyPair::generate();
            let t = f.sign(Claims::create(Duration::from_hours(1))).unwrap();
            println!("fn-dsa-512 sk={} pk={} sig_b64url_chars={} token_len={}", f.to_bytes().len(), f.public_key().to_bytes().len(), t.rsplit('.').next().unwrap().len(), t.len());
        }
        // jwk <skhex> <kid>
        "jwk" => {
            let kp = FNDSA512KeyPair::from_bytes(&hexd(&a[2])).expect("sk import").with_key_id(&a[3]);
            let mut pk = kp.public_key();
            let thumb = kp.jwk_thumbprint();
            let pubjwk = pk.to_jwk();
            let keyid = pk.create_key_id().to_string();
            println!("{}", serde_json::json!({"priv": kp.to_jwk(), "pub": pubjwk, "thumb": thumb, "keyid": keyid}));
        }
        // jwkimport <priv-jwk> <pub-jwk> -> signs with priv jwk, verifies with pub jwk
        "jwkimport" => {
            let kp = match FNDSA512KeyPair::from_jwk(&a[2]) { Ok(k) => k, Err(e) => { println!("ERR priv {e}"); return; } };
            let pk = match FNDSA512PublicKey::from_jwk(&a[3]) { Ok(k) => k, Err(e) => { println!("ERR pub {e}"); return; } };
            let t = kp.sign(Claims::create(Duration::from_mins(5))).unwrap();
            match pk.verify_token::<NoCustomClaims>(&t, None) { Ok(_) => println!("OK {}", t), Err(e) => println!("ERR verify {e}") }
        }
        _ => panic!("cmd"),
    }
}
