# Tests

## KemBasedNetTest.Cryptography

See folder &lt;KemBased&gt;/KemBasedNetTest/Cryptography

### TestHybridMlKem

Assuming the Key-Exchange algorithms "MLKem" and "CompositeMLKem" as well as the encryption algorithm "AES-GCM" are 
working well, it should be sufficient to verify key-import/-export and Encapsulate-/Decapsulate-calls are 
forwarded to the correct key exchange implementation, the CipherData class and the "AES-GCM" parameter are properly
assigned.

| Test | Verifys |
| --- | --- |
| _00_IsSupported | - IsSupported (PQC-Algorithms supported by platform) |
| _01_Export&lt;...&gt; | - ExportPrivateKey<br>- ExportPkcs8PrivateKey<br>- ExportEncapsulationKey<br>- ExportSubjectPublicKeyInfo<br>- ExportSubjectPublicKeyInfoPem |
| _02_Import&lt;...&gt; | - ImportPrivateKey<br>- ImportPkcs8PrivateKey<br>- ImportEncapsulationKey<br>- ImportSubjectPublicKeyInfo<br>- ImportSubjectPublicKeyInfoPem |
| _03_CipherData | - HybridMlKemCipherData, Serialize/Deserialize<br>- Encrypt, "HybridMlKemCipherData" parameter assignment |
| _04_RoundTrip&lt;...&gt; | - Decrypt |

