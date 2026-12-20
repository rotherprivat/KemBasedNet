# KemBasedNet

This project provides a .NET implementation of a Post Quantum Cryptograpy (**PQC**) public-/private-key algorithm for encrypting and 
decrypting data, based on the key exchange algorithms ML-KEM and CompositeMLKem.

[API Documentation](https://rotherprivat.github.io/KemBasedNet/)

## Disclaimer

This library is provided "**as is**", without warranty of any kind, express or implied. The authors 
and contributors make no guarantees regarding the accuracy, reliability, security, or fitness for a 
particular purpose of this software.

This project utilizes the official NuGet package System.Security.Cryptography.Pkcs, which is 
maintained by Microsoft. All cryptographic operations ultimately rely on the underlying 
implementation provided by the .NET platform. Any vulnerabilities, limitations, or changes in 
behavior originating from this dependency are outside the control of this project.

By using this library, you acknowledge and agree that:

- You are responsible for validating its suitability for your use case.
- You assume all risks associated with its use, including but not limited to security, data loss, or system failure.
- The authors shall not be held liable for any damages arising from the use or misuse of this software.

This library is **not intended to replace professional security audits or compliance requirements**. If 
you are working in a regulated or high-security environment, ensure proper review and testing 
before production use.

(**.NET** is a trademark of Microsoft Corporation.)

## CompositeMLKem

A package containing the CompositeMLKem algorithm is available on
- NuGet: [Rotherprivat.CompositeMLKem](https://www.nuget.org/packages/Rotherprivat.CompositeMLKem)
- GitHub: [rotherprivat / CompositeMLKem](https://github.com/rotherprivat/CompositeMLKem)

## HybridMLKem

This provides a convenient scheme for PQC safe data encryption and decryption using private-/public- keys, 
like [ECIES]( https://en.wikipedia.org/wiki/Integrated_Encryption_Scheme#Formal_description_of_ECIES) which 
is specified for traditional ECDH algorithms.

The "HybridMLKem" schema is implemented on top of one of the following Key-Exchange algorithms:
- [.NET ML-KEM implementation "System.Security.Cryptograpy.MLKem"](https://learn.microsoft.com/de-de/dotnet/api/system.security.cryptography.mlkem)
- [CompositeMLKem](#compositemlkem)

and [AES-GCM]( https://datatracker.ietf.org/doc/html/rfc5288) for data encryption.

Classes:
- HybridMLKem
- HybridMLKemCipherData

### Motivation

Private-/public-key based data encryption, on top of Key-Exchange algorithms, is a little bit 
tricky. This class is one way to implement this in an encryption-/decryption-schema. 

### Restrictions

The algorithms are standard algorithms, but encryption-/decryption-schema is not aligned with 
any standard like S/MIME.

### How to use

The "HybridMLKem" class is intended to be used as follows:

Roles:
- Alice: Decrypt data, owner of private key
- Bob: Encrypt data

Workflow:
1. Alice: Generate the key material according to the required algorithm (Alice). The private key should be handled confidentially by Alice.
2. Provide Bob with the encapsulation key (public key)
3. Bob: Encrypts the data, by using his encapsulation key
4. Forward the encrypted data and parameters for decryption to Alice. (HybridMLKemCipherData)
5. Alice: Decrypts the encrypted data by using her private key, and the parameters for decryption received from Bob.

C# code example:

```C#
string message = "The quick brown fox jumps over the lazy dog.";

// Generate the key material
var algorithm = CompositeMLKemAlgorithm.KMKem1024WithECDhP521Sha3;
using var alice = HybridMLKem.GenerateKey(algorithm);

var derPublicKey = alice.ExportSubjectPublicKeyInfo();

// Forward derPublicKey to Bob
using var bob = HybridMLKem.ImportSubjectPublicKeyInfo(derPublicKey);

// Encrypt message by using public key
var encryptedDataBlock = bob.Encrypt(Encoding.UTF8.GetBytes(message))?.Serialize();

// Forward encryptedDataBlock (encrypted message and parameters for decryption) to Alice

// Decrypt message by using private key
var decryptedBuffer = alice.Decrypt(HybridMLKemCipherData.Deserialize(encryptedDataBlock));
var decryptedMessage = Encoding.UTF8.GetString(decryptedBuffer);
```