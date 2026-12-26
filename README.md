<h1>Secure Credential Manager, HEimdall</h1>


### Introduction
HEimdall is a desktop software project for securely storing credentials such as email addresses, IDs, and passwords.

The project applies fully homomorphic encryption to minimize plaintext exposure in memory.

Future work includes implementing credential search and duplicate password detection on encrypted data using Zama's TFHE-rs.


### References

1. [1Password](https://1password.com/) - AgileBits Inc.
2. [Bitwarden](https://bitwarden.com/) - Bitwarden Inc.
3. [Proton Pass](https://proton.me/pass) - Proton AG.



### Current Functionality

Once a master password is set, each credential is encrypted and stored in a separate .bin file within a randomly named subdirectory under %LOCALAPPDATA%\HEimdall\Vault\.

The master password must be entered when launching the application, saving a new password, or setting or changing the master password itself.

The master password and the encryption/decryption keys derived from it are not persistently stored on disk; they are present in memory only while needed.



