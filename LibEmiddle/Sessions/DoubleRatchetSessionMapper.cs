using LibEmiddle.Domain;

namespace LibEmiddle.Sessions
{
    /// <summary>
    /// Converts Double Ratchet session state to and from its serializable form.
    /// </summary>
    /// <remarks>
    /// This is the only place the two are mapped onto each other. Session persistence and
    /// session export both use it, so a field added to the session state is stored and
    /// exported from the same change that adds it here.
    /// </remarks>
    internal static class DoubleRatchetSessionMapper
    {
        public static DoubleRatchetSessionDto ToDto(DoubleRatchetSession session)
        {
            ArgumentNullException.ThrowIfNull(session);

            return new DoubleRatchetSessionDto
            {
                SessionId = session.SessionId,
                CipherSuite = session.CipherSuite,
                RootKey = Convert.ToBase64String(session.RootKey),
                SenderChainKey = session.SenderChainKey != null ? Convert.ToBase64String(session.SenderChainKey) : null,
                ReceiverChainKey = session.ReceiverChainKey != null ? Convert.ToBase64String(session.ReceiverChainKey) : null,
                SenderRatchetKeyPair = new KeyPairDto
                {
                    PublicKey = Convert.ToBase64String(session.SenderRatchetKeyPair.PublicKey),
                    PrivateKey = Convert.ToBase64String(session.SenderRatchetKeyPair.PrivateKey)
                },
                ReceiverRatchetPublicKey = session.ReceiverRatchetPublicKey != null ?
                    Convert.ToBase64String(session.ReceiverRatchetPublicKey) : null,
                PreviousReceiverRatchetPublicKey = session.PreviousReceiverRatchetPublicKey != null ?
                    Convert.ToBase64String(session.PreviousReceiverRatchetPublicKey) : null,
                SendMessageNumber = session.SendMessageNumber,
                ReceiveMessageNumber = session.ReceiveMessageNumber,
                PreviousSendChainLength = session.PreviousSendChainLength,
                SentMessages = session.SentMessages.ToDictionary(
                    kvp => kvp.Key,
                    kvp => Convert.ToBase64String(kvp.Value)
                ),
                // Skipped message keys are written as a list: a dictionary keyed by an object
                // cannot be represented in JSON.
                SkippedMessageKeys = new Dictionary<SkippedMessageKeyDto, string>(),
                SkippedMessageKeysList = session.SkippedMessageKeys.Select(kvp => new SkippedMessageKeyEntryDto
                {
                    Key = new SkippedMessageKeyDto
                    {
                        DhPublicKey = Convert.ToBase64String(kvp.Key.DhPublicKey),
                        MessageNumber = kvp.Key.MessageNumber
                    },
                    Value = Convert.ToBase64String(kvp.Value)
                }).ToList(),
                IsInitialized = session.IsInitialized,
                CreationTimestamp = session.CreationTimestamp
            };
        }

        public static DoubleRatchetSession FromDto(DoubleRatchetSessionDto dto)
        {
            ArgumentNullException.ThrowIfNull(dto);

            var session = new DoubleRatchetSession
            {
                SessionId = dto.SessionId,
                CipherSuite = dto.CipherSuite,
                RootKey = Convert.FromBase64String(dto.RootKey),
                SenderChainKey = dto.SenderChainKey != null ? Convert.FromBase64String(dto.SenderChainKey) : null,
                ReceiverChainKey = dto.ReceiverChainKey != null ? Convert.FromBase64String(dto.ReceiverChainKey) : null,
                SenderRatchetKeyPair = new KeyPair
                {
                    PublicKey = Convert.FromBase64String(dto.SenderRatchetKeyPair.PublicKey),
                    PrivateKey = Convert.FromBase64String(dto.SenderRatchetKeyPair.PrivateKey)
                },
                ReceiverRatchetPublicKey = dto.ReceiverRatchetPublicKey != null ?
                    Convert.FromBase64String(dto.ReceiverRatchetPublicKey) : null,
                PreviousReceiverRatchetPublicKey = dto.PreviousReceiverRatchetPublicKey != null ?
                    Convert.FromBase64String(dto.PreviousReceiverRatchetPublicKey) : null,
                SendMessageNumber = dto.SendMessageNumber,
                ReceiveMessageNumber = dto.ReceiveMessageNumber,
                PreviousSendChainLength = dto.PreviousSendChainLength,
                SentMessages = new Dictionary<uint, byte[]>(),
                SkippedMessageKeys = new Dictionary<SkippedMessageKey, byte[]>(),
                IsInitialized = dto.IsInitialized,
                CreationTimestamp = dto.CreationTimestamp
            };

            foreach (var kvp in dto.SentMessages)
            {
                session.SentMessages[kvp.Key] = Convert.FromBase64String(kvp.Value);
            }

            // Prefer the list; the dictionary is only present in state written by old versions.
            if (dto.SkippedMessageKeysList != null && dto.SkippedMessageKeysList.Count > 0)
            {
                foreach (var entry in dto.SkippedMessageKeysList)
                {
                    var key = new SkippedMessageKey(
                        Convert.FromBase64String(entry.Key.DhPublicKey),
                        entry.Key.MessageNumber
                    );
                    session.SkippedMessageKeys[key] = Convert.FromBase64String(entry.Value);
                }
            }
            else
            {
                foreach (var kvp in dto.SkippedMessageKeys)
                {
                    var key = new SkippedMessageKey(
                        Convert.FromBase64String(kvp.Key.DhPublicKey),
                        kvp.Key.MessageNumber
                    );
                    session.SkippedMessageKeys[key] = Convert.FromBase64String(kvp.Value);
                }
            }

            return session;
        }
    }
}
