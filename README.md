# ruby-vault

ruby-vault is a lightweight command-line encrypted file vault written in Ruby.
It allows you to securely store, list, retrieve, and delete files inside password-protected vaults using modern encryption.

---

## Features

* Create encrypted vaults
* Store any file securely
* AES-256-GCM encryption (authenticated encryption)
* PBKDF2 key derivation (200,000 iterations)
* List stored files with unique IDs
* Extract files back to disk
* Delete files from vault
* Local-only storage

---

## How It Works

Each vault uses:

* A unique random salt per vault
* PBKDF2-HMAC-SHA256 to derive encryption keys from passwords
* AES-256-GCM for encryption + integrity protection
* Encrypted metadata file to track stored files

---

## Installation

Clone the repository:

```bash
git clone https://github.com/cigawets/ruby-vault.git
cd ruby-vault
```

Make sure Ruby is installed:

```bash
ruby -v
```

---

## Usage

### Create a vault

```bash
ruby vault.rb init myvault
```

---

### Add a file

```bash
ruby vault.rb add myvault notes.txt
```

---

### List files

```bash
ruby vault.rb list myvault
```

Example output:

```
a1b2c3d4e5f6g7h8 - notes.txt
```

---

### Extract a file

```bash
ruby vault.rb get myvault <file_id>
```

The file will be restored in the current directory.

---

### Delete a file

```bash
ruby vault.rb delete myvault <file_id>
```

---

## Security Notes

* Designed for local use only
* Not a production-grade encryption system
* Passwords are never stored, only derived via PBKDF2
* Losing your password permanently locks the vault

---

## Project Structure

```
vaults/
  myvault/
    config.json #salt + configuration
    meta.rest #encrypted file index
    files/ #encrypted file blobs
```

---

## Why I built this

ruby-vault was created to explore:

* Ruby CLI development
* Practical cryptography usage
* Secure file storage design
* AES-GCM + PBKDF2 in real applications

---

## Disclaimer

This project is for educational and personal use only.
It should not be used for high-security or production environments.
