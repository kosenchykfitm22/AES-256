using System;
using System.Security.Cryptography;
using System.Text;

public static class KeyManager
{
    private static byte[]? CurrentKey { get; set; }
    private static DateTime NextRotationTime { get; set; } = DateTime.UtcNow.AddHours(24);

    public static byte[] GenerateKey(int keySizeInBytes = 32)
    {
        return RandomNumberGenerator.GetBytes(keySizeInBytes);
    }

    public static byte[] GetCurrentKey()
    {
        if (CurrentKey == null)
        {
            CurrentKey = GenerateKey();
        }
        else if (DateTime.UtcNow >= NextRotationTime)
        {
            RotateKey();
        }
        return CurrentKey;
    }

    public static void RotateKey()
    {
        CurrentKey = GenerateKey();
        NextRotationTime = DateTime.UtcNow.AddHours(24);
    }
}

public static class AesGcmEncryptor
{
    public const int NonceSize = 12;
    public const int TagSize = 16;

    public static byte[] Encrypt(string plainText)
    {
        if (string.IsNullOrEmpty(plainText))
            throw new ArgumentNullException(nameof(plainText));

        byte[] key = KeyManager.GetCurrentKey();
        byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);

        byte[] cipherBytes = new byte[plainBytes.Length];
        byte[] tag = new byte[TagSize];

        using (var aesGcm = new AesGcm(key, TagSize))
        {
            aesGcm.Encrypt(nonce, plainBytes, cipherBytes, tag);
        }

        var output = new byte[NonceSize + TagSize + cipherBytes.Length];
        Buffer.BlockCopy(nonce, 0, output, 0, NonceSize);
        Buffer.BlockCopy(tag, 0, output, NonceSize, TagSize);
        Buffer.BlockCopy(cipherBytes, 0, output, NonceSize + TagSize, cipherBytes.Length);

        return output;
    }

    public static string Decrypt(byte[] encryptedData)
    {
        if (encryptedData == null || encryptedData.Length < NonceSize + TagSize)
            throw new ArgumentException("Invalid encrypted data format (too short).");

        byte[] key = KeyManager.GetCurrentKey();
        int cipherLength = encryptedData.Length - NonceSize - TagSize;

        byte[] nonce = new byte[NonceSize];
        byte[] tag = new byte[TagSize];
        byte[] cipherBytes = new byte[cipherLength];

        Buffer.BlockCopy(encryptedData, 0, nonce, 0, NonceSize);
        Buffer.BlockCopy(encryptedData, NonceSize, tag, 0, TagSize);
        Buffer.BlockCopy(encryptedData, NonceSize + TagSize, cipherBytes, 0, cipherLength);

        byte[] decryptedBytes = new byte[cipherLength];

        using (var aesGcm = new AesGcm(key, TagSize))
        {
            try
            {
                aesGcm.Decrypt(nonce, cipherBytes, tag, decryptedBytes);
                return Encoding.UTF8.GetString(decryptedBytes);
            }
            catch (CryptographicException)
            {
                throw new SecurityException("Authentication failed: data has been tampered with or key is incorrect.");
            }
        }
    }
}

public class SecurityException : Exception
{
    public SecurityException(string message) : base(message) { }
}

class Program
{
    static void Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        while (true)
        {
            Console.WriteLine("\nОберіть операцію:");
            Console.WriteLine("  1 - Шифрування (Encrypt)");
            Console.WriteLine("  2 - Дешифрування (Decrypt)");
            Console.WriteLine("  3 - Тест стійкості (Tamper Test)");
            Console.WriteLine("  0 - Вихід");

            Console.Write("Ваш вибір: ");
            string? choice = Console.ReadLine();

            try
            {
                switch (choice)
                {
                    case "1":
                        PerformEncryption();
                        break;
                    case "2":
                        PerformDecryption();
                        break;
                    case "3":
                        PerformTamperingTest();
                        break;
                    case "0":
                        Console.WriteLine("Вихід з програми.");
                        return;
                    default:
                        Console.WriteLine("Невірний вибір. Спробуйте ще раз.");
                        break;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"\nПОМИЛКА: {ex.Message}");
            }
        }
    }

    private static void PerformEncryption()
    {
        Console.WriteLine("\n--- ОПЕРАЦІЯ ШИФРУВАННЯ ---");
        Console.Write("Введіть відкритий текст: ");
        string? plainText = Console.ReadLine();

        if (string.IsNullOrWhiteSpace(plainText))
        {
            Console.WriteLine("Введення не може бути порожнім.");
            return;
        }

        byte[] encryptedData = AesGcmEncryptor.Encrypt(plainText);
        string base64Ciphertext = Convert.ToBase64String(encryptedData);

        Console.WriteLine("\n[УСПІШНО] Шифрування завершено.");
        Console.WriteLine($"  -> Шифротекст (Base64): {base64Ciphertext}");
        Console.WriteLine("Збережіть цей рядок для дешифрування.");
    }

    private static void PerformDecryption()
    {
        Console.WriteLine("\n--- ОПЕРАЦІЯ ДЕШИФРУВАННЯ ---");
        Console.Write("Введіть Base64 шифротекст (Nonce+Tag+Cipher): ");
        string? base64Ciphertext = Console.ReadLine();

        if (string.IsNullOrWhiteSpace(base64Ciphertext))
        {
            Console.WriteLine("Введення не може бути порожнім.");
            return;
        }

        byte[] encryptedData;
        try
        {
            encryptedData = Convert.FromBase64String(base64Ciphertext);
        }
        catch (FormatException)
        {
            throw new ArgumentException("Введено недійсний Base64 рядок.");
        }

        string decryptedMessage = AesGcmEncryptor.Decrypt(encryptedData);

        Console.WriteLine("\n[УСПІШНО] Дешифрування завершено.");
        Console.WriteLine($"  -> Дешифрований текст: {decryptedMessage}");
    }

    private static void PerformTamperingTest()
    {
        Console.WriteLine("\n--- ТЕСТ СТІЙКОСТІ (GCM Цілісність) ---");
        string testMessage = "Це повідомлення для перевірки стійкості до підробки.";

        byte[] encryptedData = AesGcmEncryptor.Encrypt(testMessage);

        byte[] tamperedData = new byte[encryptedData.Length];
        Buffer.BlockCopy(encryptedData, 0, tamperedData, 0, encryptedData.Length);

        int cipherLength = encryptedData.Length - AesGcmEncryptor.NonceSize - AesGcmEncryptor.TagSize;
        if (cipherLength <= 0)
        {
            Console.WriteLine("Повідомлення занадто коротке для тесту.");
            return;
        }

        int randomOffset = new Random().Next(0, cipherLength);
        int randomCipherIndex = AesGcmEncryptor.NonceSize + AesGcmEncryptor.TagSize + randomOffset;

        tamperedData[randomCipherIndex] = (byte)(tamperedData[randomCipherIndex] + 1);

        Console.WriteLine("Спроба дешифрувати свідомо змінений шифротекст...");

        try
        {
            AesGcmEncryptor.Decrypt(tamperedData);

            Console.WriteLine("\n[ПІДСУМОК] ПРОВАЛ! GCM не відхилив підроблені дані.");
        }
        catch (SecurityException ex)
        {
            Console.WriteLine("\n[ПІДСУМОК] УСПІШНО! GCM відхилив підроблені дані.");
            Console.WriteLine($"  -> Система безпеки спрацювала: {ex.Message}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"\n[ПІДСУМОК] НЕОЧІКУВАНА ПОМИЛКА: {ex.Message}");
        }
    }
}