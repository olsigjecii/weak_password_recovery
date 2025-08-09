# Weak Password Recovery in Rust: A Snyk Learn Lesson

## 📖 Lesson Summary

This lesson demonstrates a **Weak Password Recovery** vulnerability within a Rust application built with the `actix-web` framework.

Weak password recovery occurs when an application's mechanism for resetting forgotten passwords can be subverted by an attacker, allowing them to reset another user's password without their consent.This often leads to a full account takeover.

The core vulnerability we will explore is the use of a **predictable, non-random password reset token**. Specifically, the application generates a token by simply creating an MD5 hash of the user's email address. [cite: 38] Because MD5 hashes are deterministic, an attacker who knows their victim's email can generate the exact same token, bypass the email verification step, and reset the password.

This project implements two distinct API paths:
* `/vulnerable`: Demonstrates the flawed password reset flow using a predictable MD5 hash.
* `/secure`: Shows the mitigated flow using a cryptographically strong, randomly generated UUID as the reset token. [cite: 64, 84]

## 🚀 Application Setup

Follow these steps to get the demo application running on your local machine.

### Prerequisites
* [Rust programming language](https://www.rust-lang.org/tools/install) installed.
* A command-line terminal with `curl`.

### Instructions

1. **Save the Code**: Save the `Cargo.toml` and `src/main.rs` files provided above into a new directory named `weak-password-recovery-lesson`.

2. **Run the Application**: Open your terminal, navigate into the project directory, and start the server with Cargo.

    ```bash
    cd weak-password-recovery-lesson
    cargo run
    ```
    
    The server will start on `http://127.0.0.1:8080`. You will see log messages in your terminal.

## 💥 Demonstrating the Vulnerability

Here, we'll play the role of Roger, the pentester, who wants to take over his neighbor Karen's electricity account to turn off her floodlights. He knows her email address is `karen@example.com`.

### Step 1: Roger Calculates the Vulnerable Token

Roger doesn't need to interact with the server yet. He knows the system uses a weak algorithm (MD5 of the email). He can calculate the token on his own machine.

You can generate the same MD5 hash using an online tool or a command-line utility. For `karen@example.com`, the MD5 hash is:

```bash
curl -X POST http://127.0.0.1:8080/secure/forgot-password \
-H "Content-Type: application/json" \
-d '{"email": "karen@example.com"}'
```

`55A898A889354467C4A4244242131235` (Note: Your hash may be lowercase, which also works).

### Step 2: Roger Resets Karen's Password

Now, Roger uses the token he calculated to directly call the password reset endpoint. He doesn't need access to Karen's email because he already knows the "secret" token.

Open a **new terminal** and run the following `curl` command:

```bash
curl -X POST http://127.0.0.1:8080/vulnerable/reset-password \
-H "Content-Type: application/json" \
-d '{
    "token": "55a898a889354467c4a4244242131235",
    "new_password": "lights_off_forever"
}'
```
