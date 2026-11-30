# Smart Card Authentication Demo

An educational Java desktop application demonstrating certificate-based smart card authentication (PKI-AUTH) in a simulated industrial workstation environment. The project is inspired by the PIV authentication mechanism and the PKI capabilities of commercial smart cards such as HID Crescendo 4000.

The smart card and reader are simulated, while the cryptographic operations and laboratory certificates are real. This is an academic demonstrator, not official HID software or a certified PIV implementation.

## Features

- Virtual smart card insertion and removal
- X.509 certificate inspection and PKIX trust validation
- PIN verification and card blocking after three consecutive failed attempts
- RSA-2048 challenge-response authentication using SHA256withRSA
- Fresh 32-byte random challenges generated using `SecureRandom`
- Access decisions based on the registered operator certificate
- Replay attack demonstration
- Real-time authentication flow and technical event log
- Java Swing interface styled with FlatLaf

## Technologies

Java (JDK 17 or later), Swing, FlatLaf, Java Cryptography Architecture (JCA), X.509, PKIX and PKCS#12.

## Getting started

### Run with IntelliJ IDEA

1. Clone or download the repository and open its root directory in IntelliJ IDEA.
2. Select an installed JDK (17 or later) in **File > Project Structure > Project**.
3. Mark `src/` as **Sources Root** and `resources/` as **Resources Root**.
4. In **Project Structure > Libraries**, add FlatLaf from Maven and attach it to the project module. For the updated interface, use the FlatLaf version installed during development (the suggested Maven coordinate is `com.formdev:flatlaf:3.7.1`).
5. Open `src/SmartCardDemo.java` and run its `main()` method.

No physical smart card reader is required. The interface is currently in Romanian.

## Demonstration

The demonstration PIN is `123456` for all virtual cards.

1. Select the authorized operator card and insert it into the virtual reader.
2. Inspect its X.509 certificate.
3. Enter the demonstration PIN and authenticate.
4. Observe the certificate validation, PIN verification, challenge generation, signature creation, signature verification and access decision.
5. Use the replay test to check that a previous signature does not validate against a new challenge.

## Test scenarios

| Scenario | Expected result |
| --- | --- |
| Authorized card and correct PIN | Access granted |
| Incorrect PIN | Access denied |
| Three consecutive incorrect PIN attempts | Virtual card blocked |
| No card inserted | Access denied |
| Trusted visitor without authorization | Access denied |
| Untrusted external certificate | Access denied |
| Previous signature replayed against a new challenge | Access denied |

To run the built-in automated checks in IntelliJ, add `--self-test` to **Program arguments** in the run configuration for `SmartCardDemo.main()` and run it again.

## Application Preview

![Application Preview](Preview.png)

## Project structure

```text
src/
  SmartCardDemo.java   # Swing interface and authentication logic
resources/            # Laboratory certificates, keystores and application icon
README.md             # Project documentation
```

## Security limitations

This application is for educational use only. Card possession, PIN verification, PIN blocking and workstation access are simulated. The included PKCS#12 files contain intentionally distributable laboratory private keys; the demonstration PIN and keystore password are not production secrets. The software does not provide hardware-backed key isolation. It does not communicate with a physical card through APDU/PC-SC, implement certificate revocation checks (CRL/OCSP), or provide a complete PIV implementation. Never use these demonstration credentials in a real system.

## References

- [NIST FIPS 201-3 — PIV authentication mechanisms](https://pages.nist.gov/FIPS201/authentication/)
- [NIST SP 800-73 Part 2 — PIV card application command interface](https://csrc.nist.gov/pubs/sp/800/73/pt2/5/final)
- [NIST SP 800-78-5 — Cryptographic algorithms and key sizes for PIV](https://csrc.nist.gov/pubs/sp/800/78/5/final)
- [HID Crescendo API documentation](https://docs.hidglobal.com/crescendo/api/home.htm)


