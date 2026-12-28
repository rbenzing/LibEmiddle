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
    #region State Management and Serialization

    public async Task<string> GetSerializedStateAsync()
    {
        ThrowIfDisposed();

        await _sessionLock.WaitAsync();
        try
        {
            return SerializeStateLocked();
        }
        finally
        {
            _sessionLock.Release();
        }
    }

    private string SerializeStateLocked()
    {
            var keyState = new GroupKeyState
            {
                GroupId = _groupId,
                LastRotationTimestamp = _lastRotationTimestamp,
                SenderState = new GroupSenderStateDto
                {
                    ChainKey = Convert.ToBase64String(_currentChainKey),
                    Iteration = _currentIteration,
                    CreationTimestamp = _lastRotationTimestamp
                },
                ReceiverStates = _senderKeys.ToDictionary(
                    kvp => kvp.Key,
                    kvp => Convert.ToBase64String(kvp.Value.ChainKey)),
                ReceiverIterations = _senderKeys.ToDictionary(kvp => kvp.Key, kvp => kvp.Value.Iteration)
            };

            // The live member lists are the record; the group info only carries them to disk.
            GroupInfo groupInfo = _groupInfo?.Clone() ?? new GroupInfo { GroupId = _groupId };
            groupInfo.Members = new ConcurrentDictionary<string, GroupMember>(_members);
            groupInfo.RemovedMembers = new ConcurrentDictionary<string, long>(_removedMembers);

            var sessionState = new GroupSessionState
            {
                SessionId = SessionId,
                GroupId = _groupId,
                State = State,
                CreatedAt = CreatedAt,
                RotationStrategy = RotationStrategy,
                KeyState = keyState,
                GroupInfo = groupInfo,
                SeenMessageIds = _seenMessageIds.ToDictionary(kvp => kvp.Key, kvp => kvp.Value.IdsInOrder.ToList()),
                LastSeenSequences = new Dictionary<string, long>(_lastSeenSequence),
                JoinTimestamps = new Dictionary<string, long>(_joinTimestamps)
            };

            return JsonSerialization.Serialize(sessionState);
    }

    public async Task<bool> RestoreSerializedStateAsync(string serializedState)
    {
        ThrowIfDisposed();
        ArgumentException.ThrowIfNullOrEmpty(serializedState);

        await _sessionLock.WaitAsync();
        try
        {
            var sessionState = JsonSerialization.Deserialize<GroupSessionState>(serializedState);
            if (sessionState?.GroupId != _groupId)
                return false;

            // Restore key state
            if (sessionState.KeyState?.SenderState != null)
            {
                _currentChainKey = Convert.FromBase64String(sessionState.KeyState.SenderState.ChainKey);
                _currentIteration = sessionState.KeyState.SenderState.Iteration;
                _lastRotationTimestamp = sessionState.KeyState.LastRotationTimestamp;

                // Restore receiver states
                foreach (var kvp in sessionState.KeyState.ReceiverStates)
                {
                    _senderKeys[kvp.Key] = new GroupSenderState
                    {
                        ChainKey = Convert.FromBase64String(kvp.Value),
                        // State saved by 3.1.3 or earlier holds no iterations.
                        Iteration = sessionState.KeyState.ReceiverIterations.GetValueOrDefault(kvp.Key),
                        CreationTimestamp = sessionState.KeyState.LastRotationTimestamp
                    };
                }
            }

            // Restore session state. A state saved for this session keeps its identity, so
            // that later saves replace it rather than add a second copy.
            if (!string.IsNullOrEmpty(sessionState.SessionId))
            {
                SessionId = sessionState.SessionId;
                CreatedAt = sessionState.CreatedAt;
            }
            State = sessionState.State;
            RotationStrategy = sessionState.RotationStrategy;

            // Restore group info and members
            if (sessionState.GroupInfo != null)
            {
                _groupInfo = sessionState.GroupInfo;
                CreatorPublicKey = sessionState.GroupInfo.CreatorPublicKey ?? CreatorPublicKey;

                // State saved by 3.1.3 or earlier lists no members; this user stays one.
                if (!sessionState.GroupInfo.Members.IsEmpty)
                    _members.Clear();

                foreach (var member in sessionState.GroupInfo.Members)
                {
                    _members[member.Key] = member.Value;
                }

                foreach (var removed in sessionState.GroupInfo.RemovedMembers)
                {
                    _removedMembers[removed.Key] = removed.Value;
                }
            }

            foreach (var sender in sessionState.SeenMessageIds)
            {
                var seen = _seenMessageIds.GetOrAdd(sender.Key, _ => new SeenMessageIdSet());
                foreach (string messageId in sender.Value)
                    seen.RecordIfNew(messageId, MaxSeenMessageIdsPerSender);
            }
            foreach (var sender in sessionState.LastSeenSequences)
                _lastSeenSequence[sender.Key] = sender.Value;
            foreach (var member in sessionState.JoinTimestamps)
                _joinTimestamps[member.Key] = member.Value;

            return true;
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(GroupSession), $"Failed to restore session state: {ex.Message}");
            return false;
        }
        finally
        {
            _sessionLock.Release();
        }
    }

    #endregion
}
