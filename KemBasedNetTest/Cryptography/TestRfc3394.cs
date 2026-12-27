using Rotherprivat.Cryptography;
using Rotherprivat.KemBasedNet.Cryptography.Internal;
using System;
using System.Collections.Generic;
using System.Text;

namespace Rotherprivat.KemBasedNetTest.Cryptography
{

    [TestClass]
    public class TestRfc3394
    {
        // Test vectors from RFC 3394, Chapter 4 (https://www.rfc-editor.org/info/rfc3394)
        // ["Kek", "KeyData", "Ciphertext"]
        private static IEnumerable<object[]> Rfc3394TestVectors
        {
            get
            {
                return
                [
                    ["000102030405060708090A0B0C0D0E0F", "00112233445566778899AABBCCDDEEFF", "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"],
                    ["000102030405060708090A0B0C0D0E0F1011121314151617", "00112233445566778899AABBCCDDEEFF", "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D"],
                    ["000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00112233445566778899AABBCCDDEEFF", "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7"],
                    ["000102030405060708090A0B0C0D0E0F1011121314151617", "00112233445566778899AABBCCDDEEFF0001020304050607", "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2"],
                    ["000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00112233445566778899AABBCCDDEEFF0001020304050607", "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1"],
                    ["000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F", "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"]
                ];
            }
        }


        [TestMethod]
        [DynamicData(nameof(Rfc3394TestVectors))]
        public void _00_Wrap(string kekHex, string keyDataHex, string ciphertextHex)
        {
            var kek = Convert.FromHexString(kekHex);
            var keyData = Convert.FromHexString(keyDataHex);
            var ciphertext = Convert.FromHexString(ciphertextHex);

            var wrapped = Rfc3394.Wrap(kek, keyData);
                Assert.AreSequenceEqual(ciphertext, wrapped, "Wrapped ciphertext does not match expected value.");
        }

        [TestMethod]
        [DynamicData(nameof(Rfc3394TestVectors))]
        public void _01_Unwrap(string kekHex, string keyDataHex, string ciphertextHex)
        {
            var kek = Convert.FromHexString(kekHex);
            var keyData = Convert.FromHexString(keyDataHex);
            var ciphertext = Convert.FromHexString(ciphertextHex);

            var unwrapped = Rfc3394.Unwrap(kek, ciphertext);
            Assert.AreSequenceEqual(keyData, unwrapped, "Unwrapped key data does not match expected value.");
        }
    }
}
