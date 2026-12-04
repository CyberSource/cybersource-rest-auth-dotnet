using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AuthenticationSdk.util;
using NUnit.Framework;

namespace AuthenticationSdkTests.NetCore.util
{
    /// <summary>
    /// Verifies PKCS#12 key-storage flags and BouncyCastle-based metadata loading.
    /// </summary>
    [TestFixture]
    public class UtilityKeyStorageFlagsTests
    {
        private static readonly string ResourceDir =
            Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..", "..", "..", "Resource"));

        /// <summary>
        /// Ensures Windows imports avoid machine key storage and request ephemeral key storage.
        /// </summary>
        [Test]
        public void GetP12KeyStorageFlags_Windows_DoesNotUseMachineKeySet_UsesEphemeralBit()
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                Assert.Ignore("This assertion verifies Windows-specific ephemeral key-storage behavior.");
            }

            X509KeyStorageFlags flags = InvokeInternalUtility<X509KeyStorageFlags>("GetP12KeyStorageFlags");

            Assert.That(flags.HasFlag(X509KeyStorageFlags.Exportable), Is.True,
                "P12 import must keep keys exportable for existing JWT signing/decryption flows.");
            Assert.That(flags.HasFlag(X509KeyStorageFlags.MachineKeySet), Is.False,
                "P12 imports must not use MachineKeySet, which can trigger legacy CAPI provider selection.");
            Assert.That(((int)flags & 0x20) != 0, Is.True,
                "P12 imports on legacy-target builds must set the EphemeralKeySet bit (0x20).");
        }

        /// <summary>
        /// Ensures a wrong PKCS#12 password produces the normalized cryptographic error.
        /// </summary>
        [Test]
        public void LoadCertificatesFromP12_WrongPassword_ThrowsNormalizedCryptographicException()
        {
            string sourceP12 = Path.Combine(ResourceDir, "testrest.p12");

            CryptographicException ex = Assert.Throws<CryptographicException>(() =>
                InvokeInternalUtility<X509Certificate2Collection>("LoadCertificatesFromP12", sourceP12, "definitely-wrong-password"));

            Assert.That(ex.Message, Does.Contain("The specified network password is not correct."),
                "The helper should normalize wrong-password failures to the SDK's expected message.");
        }

        /// <summary>
        /// Ensures metadata loading returns certificates without creating private-key handles.
        /// </summary>
        [Test]
        public void LoadCertificatesFromP12_ReturnsPublicCertificatesOnly_ForMetadataReads()
        {
            string sourceP12 = Path.Combine(ResourceDir, "testrest.p12");

            X509Certificate2Collection certs = InvokeInternalUtility<X509Certificate2Collection>("LoadCertificatesFromP12", sourceP12, "testrest");

            Assert.That(certs, Is.Not.Null);
            Assert.That(certs.Count, Is.GreaterThan(0), "Expected at least one certificate from the test P12.");
            Assert.That(certs[0].HasPrivateKey, Is.False,
                "Metadata-only P12 loads should not materialize private-key handles.");
        }

        /// <summary>
        /// Invokes a non-public static utility method for direct coverage of its implementation.
        /// </summary>
        /// <typeparam name="T">Expected result type.</typeparam>
        /// <param name="methodName">Name of the internal static method to invoke.</param>
        /// <param name="args">Arguments passed to the target method.</param>
        /// <returns>The method result cast to <typeparamref name="T"/>.</returns>
        private static T InvokeInternalUtility<T>(string methodName, params object[] args)
        {
            MethodInfo method = typeof(Utility).GetMethod(methodName, BindingFlags.Static | BindingFlags.NonPublic);
            Assert.That(method, Is.Not.Null, $"Utility.{methodName} internal method was not found via reflection.");

            try
            {
                return (T)method!.Invoke(null, args);
            }
            catch (TargetInvocationException ex) when (ex.InnerException != null)
            {
                throw ex.InnerException;
            }
        }
    }
}
