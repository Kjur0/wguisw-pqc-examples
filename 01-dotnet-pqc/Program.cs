using System.Security.Cryptography;
using System.Text;

Console.WriteLine("=== 1. ML-KEM-768 (FIPS 203 - wymiana kluczy) ===");

if (!MLKem.IsSupported)
{
    Console.WriteLine("ML-KEM nie jest wspierany na tej platformie (wymagany Windows 11 z nowszym SymCrypt lub Linux z OpenSSL 3.5+).");
}
else
{
    // Strona A generuje parę kluczy
    using MLKem aliceKey = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    byte[] publicKey = aliceKey.ExportEncapsulationKey();

    // Strona B enkapsuluje wspólny sekret za pomocą klucza publicznego A
    using MLKem bobPeer = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, publicKey);
    bobPeer.Encapsulate(out byte[] ciphertext, out byte[] bobSharedSecret);

    // Strona A dekapsuluje sekret
    byte[] aliceSharedSecret = aliceKey.Decapsulate(ciphertext);

    Console.WriteLine($"Public key:  {publicKey.Length} B");
    Console.WriteLine($"Ciphertext:  {ciphertext.Length} B");
    Console.WriteLine($"Sekret OK?:  {aliceSharedSecret.SequenceEqual(bobSharedSecret)}");
}

Console.WriteLine("\n=== 2. ML-DSA-65 (FIPS 204 - podpisy cyfrowe) ===");

if (!MLDsa.IsSupported)
{
    Console.WriteLine("ML-DSA nie jest wspierany na tej platformie.");
}
else
{
    byte[] message = Encoding.UTF8.GetBytes("WGUiSW #184 - Crypto-agility > pojedynczy algorytm");

    using MLDsa signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
    byte[] signature = signer.SignData(message);

    byte[] pubKey = signer.ExportMLDsaPublicKey();
    using MLDsa verifier = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, pubKey);
    bool isValid = verifier.VerifyData(message, signature);

    Console.WriteLine($"Public key:  {pubKey.Length} B");
    Console.WriteLine($"Podpis:      {signature.Length} B");
    Console.WriteLine($"Weryfikacja: {isValid}");
}

// Crypto-agility: w przyszłości wystarczy zmienić tylko klasy MLKem/MLDsa na inną.
// Zrobimy to szybkim poleceniem w Visual Studio: Ctrl + . (Quick Actions and Refactorings) -> Change all occurrences