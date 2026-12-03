using System;
using System.IO;
using LibEmiddle.API;
using LibEmiddle.Crypto;
using LibEmiddle.Domain.Enums;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Gives a test its own identity-key scope in the shared key store, and removes the keys
    /// it created afterwards. Without a private scope, tests running in parallel (including
    /// the net8.0 and net10.0 test hosts, which run at the same time) read and write the
    /// same identity keys.
    /// </summary>
    internal sealed class ClientIdentityScope : IDisposable
    {
        private readonly string _path = Path.Combine(Path.GetTempPath(), $"LibEmiddle_Identity_{Guid.NewGuid()}");

        public ClientIdentityScope() => Directory.CreateDirectory(_path);

        public string PrivateKeyId => $"libemiddle:identity:{_path}:private";
        public string PublicKeyId => $"libemiddle:identity:{_path}:public";
        public string PostQuantumSeedKeyId => $"libemiddle:identity:{_path}:mldsa87:seed";

        public LibEmiddleClientOptions Options(KeyExchangeMode mode = KeyExchangeMode.Classical) => new()
        {
            TransportType = TransportType.InMemory,
            KeyExchangeMode = mode,
            IdentityKeyPath = _path,
            SessionStoragePath = _path
        };

        public void Dispose()
        {
            using var cryptoProvider = new CryptoProvider();
            foreach (string keyId in new[] { PrivateKeyId, PublicKeyId, PostQuantumSeedKeyId })
            {
                // DeleteKeyAsync throws for a key that was never stored (for example the
                // ML-DSA seed of a classical client), so only delete what exists.
                if (cryptoProvider.RetrieveKeyAsync(keyId).GetAwaiter().GetResult() != null)
                    cryptoProvider.DeleteKeyAsync(keyId).GetAwaiter().GetResult();
            }

            if (Directory.Exists(_path))
                Directory.Delete(_path, recursive: true);
        }
    }
}
