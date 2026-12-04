using System;
using System.IO;
using System.Security.Cryptography.X509Certificates;
using AuthenticationSdk.core;
using AuthenticationSdk.util;

namespace AuthenticationSdk.authentication.jwt
{
    public class JwtToken : Token
    {
        public JwtToken(MerchantConfig merchantConfig)
        {
            RequestJsonData = merchantConfig.RequestJsonData;
            HostName = merchantConfig.HostName;
            P12FilePath = merchantConfig.P12Keyfilepath;

            if (!File.Exists(P12FilePath))
            {
                throw new Exception($"{Constants.ErrorPrefix} File not found at the given path: {Path.GetFullPath(P12FilePath)}");
            }

            KeyAlias = merchantConfig.KeyAlias;
            KeyPass = merchantConfig.KeyPass;
            X509Certificate2Collection certs = Cache.FetchCachedCertificate(P12FilePath, KeyPass);
            Certificate = Cache.GetCertBasedOnKeyAlias(certs, merchantConfig.KeyAlias);
            // Expiry guard on the JWT/mTLS identity cert: the MLE path is not always exercised,
            // so this is the only pre-flight notAfter check on the signing certificate.
            CertificateUtility.ValidateCertificateExpiry(Certificate, merchantConfig.KeyAlias, Constants.MLE_CACHE_IDENTIFIER_FOR_JWT_SIGNING, Cache.Logger);
        }

        #region NEW CONSTRUCTOR
        /// <summary>
        /// Constructor for JWT with SHARED_SECRET (HS256).
        /// Does not load P12 or certificates — uses merchantKeyId and merchantsecretKey for HMAC signing.
        /// Uses the shared singleton <see cref="CertificateCache.Default"/>, preserving the previous static-cache behaviour.
        /// </summary>
        public JwtToken(IMerchantCredentialSettings merchantCredentialSettings, IMerchantRequestSettings merchantRequestSettings, bool isSharedSecret)
            : this(merchantCredentialSettings, merchantRequestSettings, isSharedSecret, CertificateCache.Default)
        {
        }

        /// <summary>
        /// Constructor overload that accepts an explicit certificate cache (for dependency injection / testing).
        /// </summary>
        /// <param name="cache">Certificate cache to use. Must not be null; use the parameterless overload for the default.</param>
        public JwtToken(IMerchantCredentialSettings merchantCredentialSettings, IMerchantRequestSettings merchantRequestSettings, bool isSharedSecret, ICache cache)
        {
            if (cache == null) throw new ArgumentNullException(nameof(cache));

            RequestJsonData = merchantRequestSettings.RequestJsonData;
            HostName = merchantCredentialSettings.HostName;

            if (isSharedSecret)
            {
                MerchantKeyId = merchantCredentialSettings.MerchantKeyId;
                MerchantSecretKey = merchantCredentialSettings.MerchantSecretKey;
            }
            else
            {
                P12FilePath = merchantCredentialSettings.P12Keyfilepath;

                KeyAlias = merchantCredentialSettings.KeyAlias;
                KeyPass = merchantCredentialSettings.KeyPass;
                X509Certificate2Collection certs = cache.FetchCachedCertificate(P12FilePath, KeyPass);
                Certificate = cache.GetCertBasedOnKeyAlias(certs, merchantCredentialSettings.KeyAlias);
                // Expiry guard on the JWT/mTLS identity cert: the MLE path is not always exercised,
                // so this is the only pre-flight notAfter check on the signing certificate.
                CertificateUtility.ValidateCertificateExpiry(Certificate, merchantCredentialSettings.KeyAlias, Constants.MLE_CACHE_IDENTIFIER_FOR_JWT_SIGNING, cache.Logger);
            }
        }
        #endregion

        public string BearerToken { get; set; }

        public string RequestJsonData { get; set; }

        public string HostName { get; set; }

        public string P12FilePath { get; set; }

        public string KeyAlias { get; set; }

        public string KeyPass { get; }

        public X509Certificate2 Certificate { get; }

        /// <summary>
        /// The merchant key ID used as the 'kid' in the JWS header for HMAC-SHA256 (HS256) JWT signing.
        /// Only populated when jwtKeyType is SHARED_SECRET.
        /// </summary>
        public string MerchantKeyId { get; set; }

        /// <summary>
        /// The Base64-encoded shared secret key used for HMAC-SHA256 (HS256) JWT signing.
        /// Only populated when jwtKeyType is SHARED_SECRET.
        /// </summary>
        public string MerchantSecretKey { get; set; }
    }
}