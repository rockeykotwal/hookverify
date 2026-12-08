use hookverify::verify_github;

fn main() {
    let secret = "It's a Secret to Everybody";
    let body = b"Hello, World!";
    let header = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    match verify_github(body, secret, Some(header)) {
        Ok(()) => println!("signature valid"),
        Err(err) => println!("rejected: {} ({err})", err.code()),
    }
    println!("{:?}", body);
    println!("{:?}", secret.as_bytes());
    println!("{}", String::from_utf8_lossy(body));
}
