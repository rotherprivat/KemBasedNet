using Rotherprivat.Cryptography;
using Rotherprivat.KemBasedNet.Cryptography.Internal;
using System;
using System.Collections.Generic;
using System.Text;

namespace Rotherprivat.KemBasedNetTest.Cryptography
{
    public class Rfc3394TestVector(string kekHex, string keyDataHex, string ciphertextHex)
    {
        public byte[] Kek { get; } = Convert.FromHexString(kekHex);
        public byte[] KeyData { get; } = Convert.FromHexString(keyDataHex);
        public byte[] Ciphertext { get; } = Convert.FromHexString(ciphertextHex);
    }


    [TestClass]
    public class TestRfc3394
    {
        // Test vectors from RFC 3394, Chapter 4 (https://www.rfc-editor.org/info/rfc3394)
        private static IEnumerable<object[]> Rfc3394TestVectors
        {
            get
            {
                return
                [
                    [new Rfc3394TestVector("000102030405060708090A0B0C0D0E0F", "00112233445566778899AABBCCDDEEFF", "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")],
                    [new Rfc3394TestVector("000102030405060708090A0B0C0D0E0F1011121314151617", "00112233445566778899AABBCCDDEEFF", "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D")],
                    [new Rfc3394TestVector("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00112233445566778899AABBCCDDEEFF", "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7")],
                    [new Rfc3394TestVector("000102030405060708090A0B0C0D0E0F1011121314151617", "00112233445566778899AABBCCDDEEFF0001020304050607", "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2")],
                    [new Rfc3394TestVector("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00112233445566778899AABBCCDDEEFF0001020304050607", "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1")],
                    [new Rfc3394TestVector("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F", "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21")]
                ];
            }
        }


        [TestMethod]
        [DynamicData(nameof(Rfc3394TestVectors))]
        public void _00_Wrap(Rfc3394TestVector vector)
        {
            var wrapped = Rfc3394.Wrap(vector.Kek, vector.KeyData);
            Assert.AreSequenceEqual(vector.Ciphertext, wrapped, "Wrapped ciphertext does not match expected value.");
        }

        [TestMethod]
        [DynamicData(nameof(Rfc3394TestVectors))]
        public void _01_Unwrap(Rfc3394TestVector vector)
        {
            var unwrapped = Rfc3394.Unwrap(vector.Kek, vector.Ciphertext);
            Assert.AreSequenceEqual(vector.KeyData, unwrapped, "Unwrapped key data does not match expected value.");
        }
    }
}
