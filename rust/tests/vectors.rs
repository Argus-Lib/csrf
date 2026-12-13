use argus_csrf::sign_nonce;
use serde_json::Value;

#[test]
fn signatures() {
    let raw = std::fs::read_to_string("../spec/vectors/csrf-v1.json").unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    for c in v["signatures"].as_array().unwrap() {
        let got = sign_nonce(c["secret"].as_str().unwrap(), c["nonce"].as_str().unwrap());
        assert_eq!(got, c["sig"].as_str().unwrap(), "nonce {}", c["nonce"]);
    }
}
