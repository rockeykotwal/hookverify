use hookverify::{Headers, Provider, VerifyOptions, verify};

fn main() {
    let secret = "It's a Secret to Everybody";
    let body = b"Hello, World!";
    let headers = Headers::from_iter([(
        "X-Hub-Signature-256",
        "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
    )]);

    match verify(
        &Provider::GitHub,
        body,
        &headers,
        secret,
        &VerifyOptions::default(),
    ) {
        Ok(()) => println!("signature valid"),
        Err(err) => println!("rejected: {} ({err})", err.code()),
    }
    println!("{:?}", body);
    println!("{:?}", secret.as_bytes());
    println!("{}", String::from_utf8_lossy(body));
}
