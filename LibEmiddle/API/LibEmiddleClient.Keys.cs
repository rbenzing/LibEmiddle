using System.Security.Cryptography;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Domain.Exceptions;
using LibEmiddle.KeyManagement;
using LibEmiddle.Messaging.Group;
using LibEmiddle.MultiDevice;
using LibEmiddle.Protocol;
using LibEmiddle.Sessions;
using LibEmiddle.Messaging.Transport;
using LibEmiddle.Messaging.Chat;
using LibEmiddle.Diagnostics;

namespace LibEmiddle.API;

public sealed partial class LibEmiddleClient
{
    /// <summary>
    /// Creates a new local X3DH key bundle for receiving messages, replacing the current one.
    /// </summary>
    /// <remarks>
    /// Key exchange messages made against the bundle it replaces can no longer be answered,
    /// so publish the new bundle straight away. To read the current bundle without replacing
    /// it, use <see cref="GetPublicKeyBundleAsync"/>.
    /// </remarks>
    /// <param name="numOneTimeKeys">Number of one-time prekeys to generate</param>
    /// <returns>A complete X3DH key bundle</returns>
    public async Task<X3DHKeyBundle> CreateLocalKeyBundleAsync(int numOneTimeKeys = 10)
    {
        ThrowIfDisposed();
        EnsureInitialized();

        try
        {
            return await _sessionManager.CreateLocalKeyBundleAsync(numOneTimeKeys);
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(LibEmiddleClient),
                $"Failed to create local key bundle: {ex.Message}");
            throw;
        }
    }

    /// <summary>
    /// Gets the public components of the local key bundle that can be shared.
    /// </summary>
    /// <remarks>
    /// Every call returns the same prekeys, and they are kept in key storage across restarts,
    /// so a peer can open a session against a bundle fetched at any earlier time. A bundle is
    /// created on the first call. One-time prekeys that have already been used are left out.
    /// </remarks>
    /// <param name="numOneTimeKeys">Number of one-time prekeys to generate if a bundle has to be created</param>
    /// <returns>A public key bundle that can be safely shared</returns>
    public async Task<X3DHPublicBundle> GetPublicKeyBundleAsync(int numOneTimeKeys = 10)
    {
        ThrowIfDisposed();
        EnsureInitialized();

        try
        {
            return await _sessionManager.GetLocalPublicKeyBundleAsync(numOneTimeKeys);
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(LibEmiddleClient),
                $"Failed to get public key bundle: {ex.Message}");
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="NotSupportedException">
    /// Thrown when the configured transport does not implement <see cref="IKeyBundleTransport"/>.
    /// </exception>
    public async Task UploadKeyBundleAsync()
    {
        ThrowIfDisposed();
        EnsureInitialized();

        if (_transport is not IKeyBundleTransport keyBundleTransport)
        {
            throw new NotSupportedException(
                "The configured transport does not support key bundle upload. " +
                "The transport must implement IKeyBundleTransport.");
        }

        try
        {
            var publicBundle = await GetPublicKeyBundleAsync();
            await keyBundleTransport.UploadKeyBundleAsync(publicBundle);
            LoggingManager.LogInformation(nameof(LibEmiddleClient), "Key bundle uploaded to transport");
        }
        catch (NotSupportedException)
        {
            throw;
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(LibEmiddleClient),
                $"Failed to upload key bundle: {ex.Message}");
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="NotSupportedException">
    /// Thrown when the configured transport does not implement <see cref="IKeyBundleTransport"/>.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// Thrown when no bundle is found for the given identity key.
    /// </exception>
    public async Task<X3DHPublicBundle> FetchRecipientKeyBundleAsync(byte[] recipientIdentityKey)
    {
        ThrowIfDisposed();
        EnsureInitialized();
        ArgumentNullException.ThrowIfNull(recipientIdentityKey);

        if (_transport is not IKeyBundleTransport keyBundleTransport)
        {
            throw new NotSupportedException(
                "The configured transport does not support key bundle fetching. " +
                "The transport must implement IKeyBundleTransport.");
        }

        try
        {
            var bundle = await keyBundleTransport.FetchKeyBundleAsync(recipientIdentityKey);

            if (bundle is null)
            {
                throw new LibEmiddleException(
                    "No key bundle found for the specified recipient identity key. " +
                    "The recipient must upload their bundle first.",
                    LibEmiddleErrorCode.KeyNotFound);
            }

            // Validate the bundle before caching, with this client's own protocol instance so
            // its cipher suite and minimum protocol version are enforced as well as the signatures.
            bool isValid = await _x3dhProtocol.ValidateKeyBundleAsync(bundle);
            if (!isValid)
            {
                throw new LibEmiddleException(
                    "Bundle validation failed. The fetched bundle may be tampered with, or it is for a " +
                    "different cipher suite or an older protocol version than this client accepts.",
                    LibEmiddleErrorCode.InvalidBundle);
            }

            // Cache the validated bundle so subsequent CreateChatSessionAsync calls can use it
            await _sessionManager.CacheRecipientBundleAsync(bundle);

            LoggingManager.LogInformation(nameof(LibEmiddleClient),
                $"Fetched, validated, and cached key bundle for recipient " +
                $"{Convert.ToBase64String(recipientIdentityKey)[..Math.Min(8, recipientIdentityKey.Length)]}");

            return bundle;
        }
        catch (NotSupportedException)
        {
            throw;
        }
        catch (LibEmiddleException)
        {
            throw;
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(LibEmiddleClient),
                $"Failed to fetch recipient key bundle: {ex.Message}");
            throw;
        }
    }
}
