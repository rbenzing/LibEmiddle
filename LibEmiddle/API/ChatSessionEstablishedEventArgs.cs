using LibEmiddle.Abstractions;

namespace LibEmiddle.API;

/// <summary>
/// Describes a chat session that was created because a peer's key exchange message arrived
/// through the transport.
/// </summary>
/// <param name="session">The new session.</param>
public sealed class ChatSessionEstablishedEventArgs(IChatSession session) : EventArgs
{
    /// <summary>
    /// The new session. Subscribe to its <c>MessageReceived</c> event in the handler: the
    /// handler runs before the peer's next message is processed, so nothing is missed.
    /// </summary>
    public IChatSession Session { get; } = session ?? throw new ArgumentNullException(nameof(session));
}
