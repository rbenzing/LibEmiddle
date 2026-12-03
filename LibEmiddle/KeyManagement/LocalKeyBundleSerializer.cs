using System.Text.Json;
using LibEmiddle.Core;
using LibEmiddle.Domain;

namespace LibEmiddle.KeyManagement
{
    /// <summary>
    /// Converts a client's own X3DH key bundles, including their private prekeys, to and from
    /// the bytes kept in key storage. The prekeys a client publishes must outlive the process:
    /// a mailbox delivers key exchange messages to a client that was offline when they were sent.
    /// </summary>
    /// <remarks>
    /// What is stored is the bundle the client currently publishes and the bundles it has
    /// retired but can still be asked to answer. The identity private key is not written; it
    /// is stored once, as the identity, and is supplied again on load. A one-time prekey is
    /// written only while its private key still exists, so a used one-time prekey is not kept
    /// at rest.
    /// </remarks>
    internal static class LocalKeyBundleSerializer
    {
        /// <summary>
        /// Serializes the client's key bundles. The caller owns the returned buffer and must
        /// clear it with <see cref="SecureMemory.SecureClear(byte[])"/>.
        /// </summary>
        /// <param name="current">The bundle the client publishes, if it has one.</param>
        /// <param name="retired">Bundles that were replaced but may still be answered.</param>
        public static byte[] Serialize(X3DHKeyBundle? current, IEnumerable<X3DHKeyBundle> retired)
        {
            ArgumentNullException.ThrowIfNull(retired);

            var stored = new StoredBundles
            {
                Current = current != null ? ToStored(current) : null,
                Retired = retired.Select(ToStored).ToList()
            };

            try
            {
                return JsonSerializer.SerializeToUtf8Bytes(stored, JsonSerialization.DefaultOptions);
            }
            finally
            {
                stored.Clear();
            }
        }

        /// <summary>
        /// Rebuilds the bundles from <see cref="Serialize"/> output.
        /// </summary>
        /// <param name="data">The stored bytes.</param>
        /// <param name="identityPrivateKey">The Ed25519 identity private key the bundles belong to.</param>
        /// <returns>
        /// The bundles, or null if <paramref name="data"/> is not a stored set of bundles. A
        /// bundle that is incomplete is left out.
        /// </returns>
        public static (X3DHKeyBundle? Current, List<X3DHKeyBundle> Retired)? Deserialize(
            ReadOnlySpan<byte> data, byte[] identityPrivateKey)
        {
            ArgumentNullException.ThrowIfNull(identityPrivateKey);

            StoredBundles? stored = null;
            try
            {
                stored = JsonSerializer.Deserialize<StoredBundles>(data, JsonSerialization.DefaultOptions);
                if (stored == null)
                    return null;

                X3DHKeyBundle? current = stored.Current != null ? FromStored(stored.Current, identityPrivateKey) : null;
                var retired = new List<X3DHKeyBundle>();
                foreach (StoredBundle retiredBundle in stored.Retired)
                {
                    if (FromStored(retiredBundle, identityPrivateKey) is { } bundle)
                        retired.Add(bundle);
                }

                return (current, retired);
            }
            catch (Exception ex) when (ex is JsonException or ArgumentException)
            {
                // Not a stored set of bundles (wrong format, wrong key sizes). The caller decides
                // what unreadable data means; nothing here is secret.
                LoggingManager.LogWarning(nameof(LocalKeyBundleSerializer),
                    $"Stored key bundles could not be read: {ex.GetType().Name}");
                return null;
            }
            finally
            {
                stored?.Clear();
            }
        }

        private static StoredBundle ToStored(X3DHKeyBundle bundle)
        {
            X3DHPublicBundle publicBundle = bundle.ToPublicBundle();
            var stored = new StoredBundle
            {
                PublicBundle = publicBundle,
                SignedPreKeyPrivate = bundle.GetSignedPreKeyPrivate(),
                PostQuantumPreKeyPrivate = bundle.GetPostQuantumPreKeyPrivate()
            };

            // The one-time prekeys are written with their private keys, not inside the public bundle.
            publicBundle.OneTimePreKeys = [];
            publicBundle.OneTimePreKeyIds = [];

            for (int i = 0; i < bundle.OneTimePreKeyIds.Count; i++)
            {
                uint id = bundle.OneTimePreKeyIds[i];
                byte[]? privateKey = bundle.GetOneTimePreKeyPrivate(id);
                if (privateKey == null)
                    continue;

                stored.OneTimePreKeys.Add(new StoredOneTimePreKey
                {
                    Id = id,
                    PublicKey = bundle.OneTimePreKeys[i],
                    PrivateKey = privateKey
                });
            }

            return stored;
        }

        private static X3DHKeyBundle? FromStored(StoredBundle stored, byte[] identityPrivateKey)
        {
            if (stored.PublicBundle == null || stored.SignedPreKeyPrivate == null)
                return null;

            X3DHPublicBundle publicBundle = stored.PublicBundle;
            var bundle = new X3DHKeyBundle
            {
                IdentityKey = publicBundle.IdentityKey ?? [],
                SignedPreKey = publicBundle.SignedPreKey ?? [],
                SignedPreKeyId = publicBundle.SignedPreKeyId,
                SignedPreKeySignature = publicBundle.SignedPreKeySignature ?? [],
                ProtocolVersion = publicBundle.ProtocolVersion ?? string.Empty,
                CreationTimestamp = publicBundle.CreationTimestamp,
                CipherSuite = publicBundle.CipherSuite,
                PostQuantumIdentityKey = publicBundle.PostQuantumIdentityKey,
                PostQuantumPreKey = publicBundle.PostQuantumPreKey,
                PostQuantumPreKeyId = publicBundle.PostQuantumPreKeyId,
                PostQuantumSignature = publicBundle.PostQuantumSignature
            };

            bundle.SetIdentityKeyPrivate(identityPrivateKey);
            bundle.SetSignedPreKeyPrivate(stored.SignedPreKeyPrivate);
            if (stored.PostQuantumPreKeyPrivate != null)
                bundle.SetPostQuantumPreKeyPrivate(stored.PostQuantumPreKeyPrivate);

            foreach (StoredOneTimePreKey oneTimePreKey in stored.OneTimePreKeys)
            {
                if (oneTimePreKey.PublicKey == null || oneTimePreKey.PrivateKey == null)
                    return null;

                bundle.OneTimePreKeys.Add(oneTimePreKey.PublicKey);
                bundle.OneTimePreKeyIds.Add(oneTimePreKey.Id);
                bundle.SetOneTimePreKeyPrivate(oneTimePreKey.Id, oneTimePreKey.PrivateKey);
            }

            return bundle.Validate() ? bundle : null;
        }

        private sealed class StoredBundles
        {
            public StoredBundle? Current { get; set; }
            public List<StoredBundle> Retired { get; set; } = [];

            /// <summary>Zeroes the private key copies this object holds.</summary>
            public void Clear()
            {
                Current?.Clear();
                foreach (StoredBundle bundle in Retired)
                    bundle.Clear();
            }
        }

        private sealed class StoredBundle
        {
            public X3DHPublicBundle? PublicBundle { get; set; }
            public byte[]? SignedPreKeyPrivate { get; set; }
            public byte[]? PostQuantumPreKeyPrivate { get; set; }
            public List<StoredOneTimePreKey> OneTimePreKeys { get; set; } = [];

            public void Clear()
            {
                if (SignedPreKeyPrivate != null)
                    SecureMemory.SecureClear(SignedPreKeyPrivate);
                if (PostQuantumPreKeyPrivate != null)
                    SecureMemory.SecureClear(PostQuantumPreKeyPrivate);

                foreach (StoredOneTimePreKey oneTimePreKey in OneTimePreKeys)
                {
                    if (oneTimePreKey.PrivateKey != null)
                        SecureMemory.SecureClear(oneTimePreKey.PrivateKey);
                }
            }
        }

        private sealed class StoredOneTimePreKey
        {
            public uint Id { get; set; }
            public byte[]? PublicKey { get; set; }
            public byte[]? PrivateKey { get; set; }
        }
    }
}
