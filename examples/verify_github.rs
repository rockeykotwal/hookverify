use hookverify::verify_github;

fn main() {
    let secret = "It's a Secret to Everybody";
    let body = b"Hello, World!";
    let header = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    let valid = verify_github(body, secret, header);
    println!("signature valid? {valid}");
}
