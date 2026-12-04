using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;
using AuthenticationSdk.util;
using Microsoft.Extensions.Logging;
using NUnit.Framework;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace AuthenticationSdkTests.NetCore.util
{
    /// <summary>
    /// Covers <see cref="CertificateUtility.ValidateCertificateExpiry(X509Certificate2, string, string, ILogger)"/>:
    /// the expiry guard that resiliency findings 4210/4215 extended to the JWT/mTLS load path, including the
    /// fix for the invalid <c>{}</c> log templates, the escalation of an already-expired certificate to an
    /// error, and the null-certificate guard.
    /// </summary>
    [TestFixture]
    public class CertificateExpiryValidationTests
    {
        private const string KeyAlias = "expiry-alias";

        [Test]
        public void ExpiredCertificate_LogsError_WithInterpolatedAliasAndDate()
        {
            X509Certificate2 cert = CreateCertificate(DateTime.Now.AddDays(-400), DateTime.Now.AddDays(-10));
            var logger = new CapturingLogger();

            CertificateUtility.ValidateCertificateExpiry(cert, KeyAlias, Constants.MLE_CACHE_IDENTIFIER_FOR_P12_CERT, logger);

            LogRecord error = logger.Records.Find(r => r.Level == LogLevel.Error);
            Assert.That(error, Is.Not.Null, "An already-expired certificate must be surfaced as an error, not a warning.");
            Assert.That(logger.Records.Exists(r => r.Level == LogLevel.Warning), Is.False,
                "An already-expired certificate must not be downgraded to a warning.");
            Assert.That(error!.Message, Does.Contain(KeyAlias), "The alias placeholder was not interpolated into the message.");
            Assert.That(error.Message, Does.Contain("expired"));
        }

        [Test]
        public void CertificateExpiringSoon_LogsWarning_WithInterpolatedPlaceholders()
        {
            // 30 days is inside the 90-day warning window.
            X509Certificate2 cert = CreateCertificate(DateTime.Now.AddDays(-10), DateTime.Now.AddDays(30));
            var logger = new CapturingLogger();

            CertificateUtility.ValidateCertificateExpiry(cert, KeyAlias, Constants.MLE_CACHE_IDENTIFIER_FOR_P12_CERT, logger);

            LogRecord warning = logger.Records.Find(r => r.Level == LogLevel.Warning);
            Assert.That(warning, Is.Not.Null, "A certificate expiring within the warning window must log a warning.");
            // Regression guard for the invalid "{}" templates: the named placeholders must be substituted,
            // so neither the literal "{}" nor the literal "{KeyAlias}" may remain in the rendered message.
            Assert.That(warning!.Message, Does.Not.Contain("{}"));
            Assert.That(warning.Message, Does.Not.Contain("{KeyAlias}"));
            Assert.That(warning.Message, Does.Not.Contain("{NotAfter}"));
            Assert.That(warning.Message, Does.Contain(KeyAlias));
        }

        [Test]
        public void ValidCertificate_LogsNothing()
        {
            // 200 days is comfortably outside the 90-day warning window.
            X509Certificate2 cert = CreateCertificate(DateTime.Now.AddDays(-10), DateTime.Now.AddDays(200));
            var logger = new CapturingLogger();

            CertificateUtility.ValidateCertificateExpiry(cert, KeyAlias, Constants.MLE_CACHE_IDENTIFIER_FOR_P12_CERT, logger);

            Assert.That(logger.Records.Exists(r => r.Level == LogLevel.Warning || r.Level == LogLevel.Error), Is.False,
                "A certificate well within validity must not log a warning or error.");
        }

        [Test]
        public void JwtSigningIdentifier_UsesJwtSpecificWording_OnExpiry()
        {
            X509Certificate2 cert = CreateCertificate(DateTime.Now.AddDays(-400), DateTime.Now.AddDays(-10));
            var logger = new CapturingLogger();

            CertificateUtility.ValidateCertificateExpiry(cert, KeyAlias, Constants.MLE_CACHE_IDENTIFIER_FOR_JWT_SIGNING, logger);

            LogRecord error = logger.Records.Find(r => r.Level == LogLevel.Error);
            Assert.That(error, Is.Not.Null);
            Assert.That(error!.Message, Does.Contain("JWT/mTLS signing certificate"),
                "The JWT/mTLS load path must use its own expiry wording.");
        }

        [Test]
        public void NullCertificate_DoesNotThrow_AndDoesNotLogWarningOrError()
        {
            var logger = new CapturingLogger();

            Assert.DoesNotThrow(() =>
                CertificateUtility.ValidateCertificateExpiry(null, KeyAlias, Constants.MLE_CACHE_IDENTIFIER_FOR_JWT_SIGNING, logger));

            Assert.That(logger.Records.Exists(r => r.Level == LogLevel.Warning || r.Level == LogLevel.Error), Is.False,
                "A null certificate must be skipped quietly, not surfaced as a warning or error.");
        }

        [Test]
        public void NullLogger_DoesNotThrow()
        {
            X509Certificate2 cert = CreateCertificate(DateTime.Now.AddDays(-400), DateTime.Now.AddDays(-10));

            Assert.DoesNotThrow(() =>
                CertificateUtility.ValidateCertificateExpiry(cert, KeyAlias, Constants.MLE_CACHE_IDENTIFIER_FOR_JWT_SIGNING, (ILogger)null));
        }

        private static X509Certificate2 CreateCertificate(DateTime notBefore, DateTime notAfter)
        {
            var random = new SecureRandom();
            var keyPairGenerator = new RsaKeyPairGenerator();
            keyPairGenerator.Init(new KeyGenerationParameters(random, 2048));
            AsymmetricCipherKeyPair keyPair = keyPairGenerator.GenerateKeyPair();

            var certGenerator = new X509V3CertificateGenerator();
            certGenerator.SetSerialNumber(BigInteger.ValueOf(Math.Abs(Guid.NewGuid().GetHashCode()) + 1));
            var name = new X509Name("CN=expiry-test");
            certGenerator.SetIssuerDN(name);
            certGenerator.SetSubjectDN(name);
            certGenerator.SetNotBefore(notBefore.ToUniversalTime());
            certGenerator.SetNotAfter(notAfter.ToUniversalTime());
            certGenerator.SetPublicKey(keyPair.Public);

            var signatureFactory = new Asn1SignatureFactory("SHA256WithRSA", keyPair.Private, random);
            Org.BouncyCastle.X509.X509Certificate bcCertificate = certGenerator.Generate(signatureFactory);

            return new X509Certificate2(bcCertificate.GetEncoded());
        }

        private sealed class LogRecord
        {
            public LogRecord(LogLevel level, string message)
            {
                Level = level;
                Message = message;
            }

            public LogLevel Level { get; }
            public string Message { get; }
        }

        private sealed class CapturingLogger : ILogger
        {
            public List<LogRecord> Records { get; } = new List<LogRecord>();

            public IDisposable BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception exception, Func<TState, Exception, string> formatter)
            {
                Records.Add(new LogRecord(logLevel, formatter(state, exception)));
            }

            private sealed class NullScope : IDisposable
            {
                public static readonly NullScope Instance = new NullScope();
                public void Dispose() { }
            }
        }
    }
}
