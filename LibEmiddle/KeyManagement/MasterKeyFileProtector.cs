using System.Security.Cryptography;
using System.Text;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;

namespace LibEmiddle.KeyManagement
{
    /// <summary>
    /// Protects key material at rest with a random 256-bit master key held in a file only
    /// its owner can read. Used where no operating system key store is available to the
    /// library (everywhere but Windows, which uses DPAPI).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The guarantee is the same as for an SSH private key file: the stored keys are as safe
    /// as the owner-only permissions on the master key file. That stops other users of the
    /// machine and anyone who obtains only the application's data directory (the master key
    /// lives in the user's profile, not next to the data). It does not stop software running
    /// as the same user. For a stronger guarantee store keys under a password, or supply an
    /// <c>IStorageProvider</c> backed by an operating system key store.
    /// </para>
    /// <para>
    /// This replaces a scheme that derived the wrapping key from the machine name and user
    /// name. Those are not secrets, so anyone holding the files could recompute the key.
    /// Data written by that scheme can still be read, see <see cref="Unprotect"/>.
    /// </para>
    /// </remarks>
    internal sealed class MasterKeyFileProtector
    {
        /// <summary>
        /// Binds ciphertexts to this scheme, so a blob from the legacy scheme (which used no
        /// associated data) can never be mistaken for one from this scheme or vice versa.
        /// </summary>
        private static ReadOnlySpan<byte> AssociatedData => "LibEmiddle-KeyProtection-v2"u8;

        private readonly string _masterKeyPath;

        /// <param name="masterKeyPath">Where the master key is stored. Created on first use.</param>
        public MasterKeyFileProtector(string masterKeyPath)
        {
            ArgumentException.ThrowIfNullOrEmpty(masterKeyPath);
            _masterKeyPath = masterKeyPath;
        }

        /// <summary>
        /// Encrypts <paramref name="data"/> under the master key with AES-256-GCM.
        /// </summary>
        /// <returns>nonce || ciphertext || tag</returns>
        public byte[] Protect(byte[] data)
        {
            ArgumentNullException.ThrowIfNull(data);

            byte[] masterKey = LoadOrCreateMasterKey();
            try
            {
                byte[] nonce = Sodium.GenerateRandomBytes(Constants.NONCE_SIZE);
                byte[] ciphertext = AES.AESEncrypt(data, masterKey, nonce, AssociatedData.ToArray());

                byte[] result = new byte[nonce.Length + ciphertext.Length];
                nonce.AsSpan().CopyTo(result);
                ciphertext.AsSpan().CopyTo(result.AsSpan(nonce.Length));
                return result;
            }
            finally
            {
                SecureMemory.SecureClear(masterKey);
            }
        }

        /// <summary>
        /// Decrypts data produced by <see cref="Protect"/>, or by the legacy scheme this class replaces.
        /// </summary>
        /// <param name="protectedData">nonce || ciphertext || tag</param>
        /// <param name="wasLegacy">
        /// True if the data was protected by the legacy machine-name scheme. The caller should
        /// protect it again with <see cref="Protect"/> so it stops depending on a guessable key.
        /// </param>
        /// <exception cref="CryptographicException">If the data cannot be decrypted under either scheme.</exception>
        public byte[] Unprotect(byte[] protectedData, out bool wasLegacy)
        {
            ArgumentNullException.ThrowIfNull(protectedData);

            if (protectedData.Length < Constants.NONCE_SIZE + Constants.AUTH_TAG_SIZE)
                throw new CryptographicException("Protected key material is too short.");

            byte[] nonce = protectedData.AsSpan(0, Constants.NONCE_SIZE).ToArray();
            byte[] ciphertext = protectedData.AsSpan(Constants.NONCE_SIZE).ToArray();

            byte[] masterKey = LoadOrCreateMasterKey();
            try
            {
                byte[] plaintext = AES.AESDecrypt(ciphertext, masterKey, nonce, AssociatedData.ToArray());
                wasLegacy = false;
                return plaintext;
            }
            catch (CryptographicException)
            {
                // Not ours: fall through and see whether it predates this scheme.
            }
            finally
            {
                SecureMemory.SecureClear(masterKey);
            }

            byte[] legacyKey = DeriveLegacyMachineKey();
            try
            {
                byte[] plaintext = AES.AESDecrypt(ciphertext, legacyKey, nonce, null);
                wasLegacy = true;
                return plaintext;
            }
            catch (CryptographicException ex)
            {
                throw new CryptographicException(
                    "Key material could not be unprotected: it was not protected by this user's master key.", ex);
            }
            finally
            {
                SecureMemory.SecureClear(legacyKey);
            }
        }

        /// <summary>
        /// The wrapping key of the scheme this class replaces, derived from the machine name
        /// and user name. Kept only so existing data can be read and re-protected.
        /// </summary>
        internal static byte[] DeriveLegacyMachineKey()
        {
            string machineId = Environment.MachineName + Environment.UserName + "LibEmiddle_v1";
            byte[] ikm = Encoding.UTF8.GetBytes(machineId);
            byte[] salt = Encoding.UTF8.GetBytes("LibEmiddle_KeyProtection_Salt_v1");
            return Sodium.HkdfDerive(ikm, salt, outputLength: Constants.AES_KEY_SIZE);
        }

        /// <summary>
        /// Restricts a file to its owner (mode 0600) on platforms with Unix permissions.
        /// Does nothing on Windows, where files inherit the profile directory's access control.
        /// </summary>
        internal static void RestrictToOwner(string filePath)
        {
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(filePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        private byte[] LoadOrCreateMasterKey()
        {
            if (!File.Exists(_masterKeyPath))
                CreateMasterKey();

            byte[] masterKey = File.ReadAllBytes(_masterKeyPath);
            if (masterKey.Length != Constants.AES_KEY_SIZE)
            {
                SecureMemory.SecureClear(masterKey);
                throw new CryptographicException(
                    $"The master key file '{_masterKeyPath}' is corrupt: expected {Constants.AES_KEY_SIZE} bytes.");
            }

            return masterKey;
        }

        private void CreateMasterKey()
        {
            string? directory = Path.GetDirectoryName(_masterKeyPath);
            if (!string.IsNullOrEmpty(directory))
            {
                if (OperatingSystem.IsWindows())
                {
                    Directory.CreateDirectory(directory);
                }
                else
                {
                    Directory.CreateDirectory(directory,
                        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }
            }

            byte[] masterKey = Sodium.GenerateRandomBytes(Constants.AES_KEY_SIZE);
            try
            {
                // CreateNew: if another process created the file first, keep its key rather
                // than overwrite it, which would orphan everything that process has protected.
                var options = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None
                };

                if (!OperatingSystem.IsWindows())
                {
                    // Owner-only from the moment the file exists, never briefly world-readable.
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }

                using var stream = new FileStream(_masterKeyPath, options);
                stream.Write(masterKey);
            }
            catch (IOException) when (File.Exists(_masterKeyPath))
            {
                LoggingManager.LogDebug(nameof(MasterKeyFileProtector),
                    "Master key was created concurrently by another process; using that key.");
            }
            finally
            {
                SecureMemory.SecureClear(masterKey);
            }
        }
    }
}
