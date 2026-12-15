<h1>Secure Credential Manager, HEimdall</h1>


### Introduction
HEimdall is a desktop software project for securely storing credentials such as email addresses, IDs, and passwords.

The project applies fully homomorphic encryption to minimize plaintext exposure in memory.

Future work includes implementing credential search and duplicate password detection on encrypted data using Microsoft SEAL.


### References

1. [1Password](https://1password.com/) - AgileBits Inc.
2. [Bitwarden](https://bitwarden.com/) - Bitwarden Inc.
3. [Proton Pass](https://proton.me/pass) - Proton AG.



### Current Functionality

Once a master password is set, passwords are encrypted and stored in the Windows Registry.

The master password must be entered when launching the application, saving a new password, or setting or changing the master password itself.

The master password and the encryption and decryption keys generated from it(the master password) are not stored in the Registry. Instead, only the public parameters needed to generate the keys are stored. These parameters allow the same keys to be generated again whenever the user enters the master password.


