using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Org.BouncyCastle.Pkcs;
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AuthenticationSdk.util
{
    public static class Utility
    {

        /// <summary>
        /// Determines the <see cref="X509KeyStorageFlags"/> to use when importing a PKCS#12 keystore.
        /// Uses <see cref="X509KeyStorageFlags.EphemeralKeySet"/> (key kept in memory only, never written
        /// to the on-disk key store) on platforms that support it, so the SDK works in sandboxed
        /// environments such as .NET MAUI on Windows, iOS and Android. macOS does not support
        /// EphemeralKeySet, so it falls back to <see cref="X509KeyStorageFlags.Exportable"/>.
        /// PersistKeySet is intentionally not used: it is a Windows key-container concept, and the
        /// only flow that reads the private key (JWT RS256 signing) requires the key to be exportable
        /// for BouncyCastle interop, not persisted. Cached certificates keep their in-memory key alive
        /// on Unix platforms for the duration they remain in MemoryCache.
        /// </summary>
        /// <remarks>
        /// EphemeralKeySet and PersistKeySet are mutually exclusive and must not be combined.
        /// </remarks>
        internal static X509KeyStorageFlags GetP12KeyStorageFlags()
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                return X509KeyStorageFlags.Exportable;
            }

#if NETFRAMEWORK || NETSTANDARD2_0
            // EphemeralKeySet (CNG, in-memory) is not a compile-time symbol on these TFMs, but its
            // runtime value (0x20) is honoured on .NET Framework 4.7.2+ / .NET Core 2.0+, routing the
            // import through CNG instead of the legacy CAPI provider that the Oct-2025 Windows hardening
            // updates (KB5066791/KB5066835) reject with NTE_BAD_PROV_TYPE (0x80090014).
            return X509KeyStorageFlags.Exportable | (X509KeyStorageFlags)0x20;
#else
            return X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet;
#endif
        }

        /// <summary>
        /// Validates that a configuration value is a positive integer.
        /// Returns the value if valid, or the default with a warning log if invalid/null.
        /// </summary>
        /// <param name="value">The configuration value to validate</param>
        /// <param name="fieldName">The name of the field (for logging purposes)</param>
        /// <param name="defaultValue">The default value to use if validation fails (can be null)</param>
        /// <param name="loggerFactory">The logger factory to create a logger instance</param>
        /// <returns>The validated value or default</returns>
        public static string GetPositiveIntOrDefault(string value, string fieldName, string defaultValue, ILoggerFactory loggerFactory = null)
        {
            ILogger logger = loggerFactory?.CreateLogger("Utility") ?? NullLogger.Instance;

            if (value != null)
            {
                if (int.TryParse(value, out int parsed) && parsed > 0)
                {
                    return value;
                }

                logger.LogWarning($"Invalid {fieldName} value '{value}'. Must be a positive integer. Using default: {defaultValue ?? "null"}");
            }
            else
            {
                logger.LogWarning($"{fieldName} is not set. Using default: {defaultValue ?? "null"}");
            }

            return defaultValue;
        }

        /// <summary>
        /// Reads a private key from a PKCS#12 (.p12 or .pfx) file.
        /// </summary>
        /// <param name="p12FilePath">Path to the PKCS#12 file.</param>
        /// <param name="password">Password to unlock the file as SecureString.</param>
        /// <returns>The RSA or ECDsa private key.</returns>
        /// <exception cref="FileNotFoundException">If the file doesn't exist.</exception>
        /// <exception cref="InvalidOperationException">If no private key is found.</exception>
        /// <exception cref="CryptographicException">If the file is invalid or the password is wrong.</exception>
        public static AsymmetricAlgorithm ReadPrivateKeyFromP12(string p12FilePath, SecureString password = null)
        {
            if (string.IsNullOrWhiteSpace(p12FilePath))
            {
                throw new ArgumentException("File path cannot be null or empty", nameof(p12FilePath));
            }

            try
            {
                // Load the certificate (including private key) from the P12 file. GetP12KeyStorageFlags
                // routes this through CNG, so GetRSAPrivateKey returns an OAEP-SHA256-capable key and the
                // load never hits the legacy CAPI provider the Oct-2025 Windows updates reject.
                var cert = new X509Certificate2(
                    p12FilePath,
                    password == null ? string.Empty : new System.Net.NetworkCredential(string.Empty, password).Password, GetP12KeyStorageFlags()
                );

                // Check if private key exists
                if (!cert.HasPrivateKey)
                {
                    throw new InvalidOperationException("No private key found in the P12 file.");
                }

                // Try RSA key
                var rsaKey = cert.GetRSAPrivateKey();
                if (rsaKey != null)
                {
                    return rsaKey;
                }

                throw new InvalidOperationException("Private key found but unsupported algorithm type.");
            }
            catch (CryptographicException ex)
            {
                throw new CryptographicException("Failed to read private key. Possible causes: wrong password, corrupted file, or unsupported format.", ex);
            }
            catch (InvalidOperationException ex)
            {
                if (ex.Message.Contains("No private key found"))
                {
                    throw new InvalidOperationException("No private key found in the P12 file.", ex);
                }
                else if (ex.Message.Contains("unsupported algorithm type"))
                {
                    throw new InvalidOperationException("Private key found but unsupported algorithm type.", ex);
                }
                throw;
            }
        }

        /// <summary>
        /// Loads the public certificates from a PKCS#12 keystore using BouncyCastle to parse the file.
        /// Used for metadata-only reads (alias / serial / KID lookups) that never need the private key, so
        /// the load never triggers Windows CryptoAPI provider negotiation and is immune to the Oct-2025
        /// Windows hardening updates (KB5066791/KB5066835) that reject the legacy RSA provider with
        /// NTE_BAD_PROV_TYPE (0x80090014) on .NET Framework / .NET Standard 2.0 hosts.
        /// </summary>
        internal static X509Certificate2Collection LoadCertificatesFromP12(string p12FilePath, string password)
        {
            if (string.IsNullOrWhiteSpace(p12FilePath))
            {
                throw new ArgumentException("File path cannot be null or empty", nameof(p12FilePath));
            }

            char[] passwordChars = (password ?? string.Empty).ToCharArray();
            Pkcs12Store store;
            try
            {
                store = LoadPkcs12Store(p12FilePath, passwordChars);
            }
            finally
            {
                Array.Clear(passwordChars, 0, passwordChars.Length);
            }

            var collection = new X509Certificate2Collection();
            var thumbprints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string alias in store.Aliases)
            {
                X509CertificateEntry entry;
                if (store.IsKeyEntry(alias))
                {
                    X509CertificateEntry[] chain = store.GetCertificateChain(alias);
                    entry = chain != null && chain.Length > 0 ? chain[0] : null;
                }
                else
                {
                    entry = store.GetCertificate(alias);
                }

                if (entry == null)
                {
                    continue;
                }

                var certificate = new X509Certificate2(entry.Certificate.GetEncoded());
                if (thumbprints.Add(certificate.Thumbprint))
                {
                    collection.Add(certificate);
                }
            }

            return collection;
        }

        private static Pkcs12Store LoadPkcs12Store(string p12FilePath, char[] password)
        {
            Pkcs12Store store = new Pkcs12StoreBuilder().Build();
            try
            {
                using (FileStream fileStream = File.OpenRead(p12FilePath))
                {
                    store.Load(fileStream, password);
                }
            }
            catch (Exception ex) when (IsKeystoreIntegrityFailure(ex))
            {
                // Normalize so callers can surface a password-specific message without leaking the password.
                throw new CryptographicException("The specified network password is not correct.", ex);
            }

            return store;
        }

        private static bool IsKeystoreIntegrityFailure(Exception ex)
        {
            string message = ex.Message ?? string.Empty;
            return message.IndexOf("integrity", StringComparison.OrdinalIgnoreCase) >= 0
                || message.IndexOf("MAC", StringComparison.OrdinalIgnoreCase) >= 0
                || message.IndexOf("password", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static SecureString ConvertStringToSecureString(string password)
        {
            if (string.IsNullOrEmpty(password))
                return null;
            var securePassword = new SecureString();
            foreach (char c in password)
            {
                securePassword.AppendChar(c);
            }
            securePassword.MakeReadOnly();
            return securePassword;
        }

        /// <summary>
        /// Checks if the provided string represents a valid boolean value ("true" or "false", case-insensitive).
        /// </summary>
        /// <param name="value">The string to validate.</param>
        /// <returns>True if the string is "true" or "false" (case-insensitive); otherwise, false.</returns>
        public static bool IsValidBooleanString(string value)
        {
            return string.Equals(value, "true", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(value, "false", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Extracts private key from file
        /// </summary>
        /// <param name="filePath">Path to PEM file</param>
        /// <param name="password">Password for encrypted keys (optional, SecureString)</param>
        /// <returns>RSA private key object</returns>
        public static RSA ExtractPrivateKeyFromFile(string filePath, SecureString password = null)
        {
            return PEMUtility.ExtractPrivateKeyFromFile(filePath, password);
        }

    }

}
