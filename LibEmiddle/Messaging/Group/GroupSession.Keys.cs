using System.Collections.Concurrent;
using System.Text;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;

namespace LibEmiddle.Messaging.Group;

public sealed partial class GroupSession
{
    #region Key Management

    public async Task<bool> RotateKeyAsync()
    {
        ThrowIfDisposed();

        await _sessionLock.WaitAsync();
        try
        {
            bool rotated = await RotateKeyInternalAsync();
            if (rotated)
                await SaveStateLockedAsync();
            return rotated;
        }
        finally
        {
            _sessionLock.Release();
        }
    }

    private Task<bool> RotateKeyInternalAsync()
    {
        if (State == SessionState.Terminated)
            throw new InvalidOperationException("Cannot rotate key: Session is terminated.");

        if (!HasPermission(GroupOperation.RotateKey))
            throw new UnauthorizedAccessException("You don't have permission to rotate the group key.");

        // Prevent infinite recursion
        if (_isRotating)
            return Task.FromResult(false);

        try
        {
            _isRotating = true;

            // Generate new chain key
            byte[] newChainKey = Sodium.GenerateRandomBytes(Constants.CHAIN_KEY_SIZE);

            // Clear old key securely
            SecureMemory.SecureClear(_currentChainKey);

            // Update state
            _currentChainKey = newChainKey;
            _currentIteration = 0;
            _lastRotationTimestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

            // Clear old sender keys
            foreach (var senderState in _senderKeys.Values)
            {
                SecureMemory.SecureClear(senderState.ChainKey);
            }
            _senderKeys.Clear();

            // Create and process distribution message
            var distribution = CreateDistributionMessage();
            ApplyDistributionMessage(distribution);

            return Task.FromResult(true);
        }
        finally
        {
            _isRotating = false;
        }
    }

    public SenderKeyDistributionMessage CreateDistributionMessage()
    {
        ThrowIfDisposed();

        // Ensure chain key is initialized
        if (_currentChainKey.Length == 0)
            throw new InvalidOperationException("Cannot create distribution message: Session chain key is not initialized. Call ActivateAsync() first.");

        var distribution = new SenderKeyDistributionMessage
        {
            GroupId = _groupId,
            ChainKey = _currentChainKey.ToArray(),
            Iteration = _currentIteration,
            SenderIdentityKey = _identityKeyPair.PublicKey,
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
        };

        // Sign the distribution message
        byte[] dataToSign = GetDistributionDataToSign(distribution);
        distribution.Signature = Sodium.SignDetached(dataToSign, _identityKeyPair.PrivateKey);

        return distribution;
    }

    public bool ProcessDistributionMessage(SenderKeyDistributionMessage distribution)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(distribution);

        _sessionLock.Wait();
        try
        {
            if (!ApplyDistributionMessage(distribution))
                return false;

            // SYNC-REQUIRED: this method is synchronous. Use Task.Run to avoid deadlocks on
            // sync contexts (ASP.NET, WPF, WinForms).
            Task.Run(SaveStateLockedAsync).GetAwaiter().GetResult();
            return true;
        }
        finally
        {
            _sessionLock.Release();
        }
    }

    /// <summary>
    /// Takes a member's sender key from a distribution message. The caller holds
    /// <see cref="_sessionLock"/> and stores the state.
    /// </summary>
    private bool ApplyDistributionMessage(SenderKeyDistributionMessage distribution)
    {
        if (distribution.GroupId != _groupId)
            return false;

        if (distribution.SenderIdentityKey == null || distribution.ChainKey == null)
            return false;

        // Check if sender is a member. Perform the cheap membership lookup before the
        // expensive Ed25519 signature verification to short-circuit non-members early.
        string senderId = GetMemberId(distribution.SenderIdentityKey);
        if (!_members.ContainsKey(senderId))
            return false;

        // Validate signature. Mandatory: an absent signature is a rejection, not a skip.
        // An unsigned distribution would install distribution.ChainKey under
        // distribution.SenderIdentityKey, which is public — full member impersonation.
        // Length is checked here too: Sodium.SignVerifyDetached throws ArgumentException
        // rather than returning false when the signature is not exactly
        // Constants.ED25519_SIGNATURE_SIZE bytes, so a non-null, non-empty, wrong-length
        // signature must be rejected before reaching it or it escapes as an unhandled
        // exception out of ProcessDistributionMessage.
        // Each distinct rejection reason is logged separately (no key material, signature, or
        // chain-key bytes included) so an operator can tell a mass-rollout of unsigned
        // distributions from a pre-2.8.0 peer apart from a wrong-length or forged signature,
        // which is more consistent with an active attack. Sender-key distributions carry no
        // version field, so this is otherwise the only diagnostic available for either case.
        if (distribution.Signature is null)
        {
            LoggingManager.LogSecurityEvent(nameof(GroupSession),
                "Sender-key distribution rejected: signature absent (expected if the sender predates mandatory group signing)",
                isAlert: true);
            return false;
        }
        if (distribution.Signature.Length != Constants.ED25519_SIGNATURE_SIZE)
        {
            LoggingManager.LogSecurityEvent(nameof(GroupSession),
                "Sender-key distribution rejected: signature has the wrong length", isAlert: true);
            return false;
        }

        byte[] dataToSign = GetDistributionDataToSign(distribution);
        if (!Sodium.SignVerifyDetached(distribution.Signature, dataToSign, distribution.SenderIdentityKey))
        {
            LoggingManager.LogSecurityEvent(nameof(GroupSession),
                "Sender-key distribution rejected: signature verification failed", isAlert: true);
            return false;
        }

        // Store the sender key state
        if (distribution.ChainKey == null || distribution.ChainKey.Length != Constants.CHAIN_KEY_SIZE)
        {
            LoggingManager.LogError(nameof(GroupSession), $"Invalid chain key length for sender {senderId}: expected {Constants.CHAIN_KEY_SIZE}, got {distribution.ChainKey?.Length ?? 0}");
            return false;
        }
        _senderKeys[senderId] = new GroupSenderState
        {
            ChainKey = distribution.ChainKey.ToArray(),
            Iteration = distribution.Iteration,
            CreationTimestamp = distribution.Timestamp
        };

        // A new distribution message establishes a fresh key epoch for this sender.
        // Reset replay-protection state so that messages in the new epoch (which start
        // iteration counting from zero again) are not incorrectly rejected.
        _lastSeenSequence.TryRemove(senderId, out _);
        _seenMessageIds.TryRemove(senderId, out _);

        // Record join time if not already recorded
        RecordJoinTime(distribution.SenderIdentityKey);

        return true;
    }

    #endregion
}
