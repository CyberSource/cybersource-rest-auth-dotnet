using System;
using System.Collections.Generic;
using AuthenticationSdk.core;
using AuthenticationSdk.util;
using NUnit.Framework;

namespace AuthenticationSdkTests.NetCore.util
{
    [TestFixture]
    public class MerchantConfigTests
    {
        private string resourceFolderPath =
            "..\\Resource";

        private Dictionary<string, string> BaseConfigDictionary()
        {
            return new Dictionary<string, string>
            {
                {"merchantID", "testrest"},
                {"merchantsecretKey", "yBJxy6LjM2TmcPGu+GaJrHtkke25fPpUX+UY6/L/1tE="},
                {"merchantKeyId", "08c94330-f618-42a3-b09d-e1e43be5efda"},
                {"authenticationType", "http_signature"},
                {"keysDirectory", resourceFolderPath},
                {"keyFilename", ""},
                {"runEnvironment", "apitest.cybersource.com"},
                {"keyAlias", ""},
                {"keyPassword", ""},
                {"enableLog", ""},
                {"logDirectory", ""},
                {"logFileMaxSize", ""},
                {"timeout", ""},
                {"proxyAddress", ""},
                {"proxyPort", ""}
            };
        }


        [Test]        
        public void NullMerchantId()
        {
            var configurationDictionary = new Dictionary<string, string>
            {
                {"merchantID", ""},
                {"merchantsecretKey", "yBJxy6LjM2TmcPGu+GaJrHtkke25fPpUX+UY6/L/1tE="},
                {"merchantKeyId", "08c94330-f618-42a3-b09d-e1e43be5efda"},
                {"authenticationType", "jwt"},
                {"keysDirectory", resourceFolderPath},
                {"keyFilename", ""},
                {"runEnvironment", "cybersource.environment.sandbox"},
                {"keyAlias", ""},
                {"keyPassword", ""},
                {"enableLog", ""},
                {"logDirectory", ""},
                {"logFileMaxSize", ""},
                {"timeout", ""},
                {"proxyAddress", ""},
                {"proxyPort", ""}
            };

            Assert.Throws<Exception>(() => new MerchantConfig(configurationDictionary));
        }


        [Test]        
        public void NullmerchantKeyId()
        {
            var configurationDictionary = new Dictionary<string, string>
            {
                {"merchantID", "testrest"},
                {"merchantsecretKey", "yBJxy6LjM2TmcPGu+GaJrHtkke25fPpUX+UY6/L/1tE="},
                {"merchantKeyId", ""},
                {"authenticationType", "http_signature"},
                {"keysDirectory", resourceFolderPath},
                {"keyFilename", ""},
                {"runEnvironment", "cybersource.environment.sandbox"},
                {"keyAlias", ""},
                {"keyPassword", ""},
                {"enableLog", ""},
                {"logDirectory", ""},
                {"logFileMaxSize", ""},
                {"timeout", ""},
                {"proxyAddress", ""},
                {"proxyPort", ""}
            };
            
            Assert.Throws<Exception>(() => new MerchantConfig(configurationDictionary));
        }

        [Test]        
        public void NullmerchantsecretKey()
        {
            var configurationDictionary = new Dictionary<string, string>
            {
                {"merchantID", "testrest"},
                {"keysDirectory", resourceFolderPath},
                {"merchantsecretKey", ""},
                {"merchantKeyId", "08c94330-f618-42a3-b09d-e1e43be5efda"},
                {"authenticationType", "http_signature"},
                {"keyFilename", ""},
                {"runEnvironment", "cybersource.environment.sandbox"},
                {"keyAlias", ""},
                {"keyPassword", ""},
                {"enableLog", ""},
                {"logDirectory", ""},
                {"logFileMaxSize", ""},
                {"timeout", ""},
                {"proxyAddress", ""},
                {"proxyPort", ""}
            };
                        
            Assert.Throws<Exception>(() => new MerchantConfig(configurationDictionary));
        }

        [Test]        
        public void MissingDictionaryKey()
        {
            var configurationDictionary = new Dictionary<string, string>
            {
                {"merchantID", "testrest"}
            };

            Assert.Throws<Exception>(() => new MerchantConfig(configurationDictionary));
        }

        [Test]        
        public void InvalidAuthType()
        {
            var configurationDictionary = new Dictionary<string, string>
            {
                {"merchantID", "testrest"},
                {"merchantsecretKey", "yBJxy6LjM2TmcPGu+GaJrHtkke25fPpUX+UY6/L/1tE="},
                {"merchantKeyId", "08c94330-f618-42a3-b09d-e1e43be5efda"},
                {"authenticationType", "Invalid"},
                {"keysDirectory", resourceFolderPath},
                {"keyFilename", ""},
                {"runEnvironment", ""},
                {"keyAlias", ""},
                {"keyPassword", ""},
                {"enableLog", ""},
                {"logDirectory", ""},
                {"logFileMaxSize", ""},
                {"timeout", ""},
                {"proxyAddress", ""},
                {"proxyPort", ""}
            };

            Assert.Throws<Exception>(() => new MerchantConfig(configurationDictionary));
        }

        [Test]        
        public void BlankAuthType()
        {
            var configurationDictionary = new Dictionary<string, string>
            {
                {"merchantID", "testrest"},
                {"merchantsecretKey", "yBJxy6LjM2TmcPGu+GaJrHtkke25fPpUX+UY6/L/1tE="},
                {"merchantKeyId", "08c94330-f618-42a3-b09d-e1e43be5efda"},
                {"authenticationType", ""},
                {"keysDirectory", resourceFolderPath},
                {"keyFilename", ""},
                {"runEnvironment", ""},
                {"keyAlias", ""},
                {"keyPassword", ""},
                {"enableLog", ""},
                {"logDirectory", ""},
                {"logFileMaxSize", ""},
                {"timeout", ""},
                {"proxyAddress", ""},
                {"proxyPort", ""}
            };

            Assert.Throws<Exception>(() => new MerchantConfig(configurationDictionary));
        }

        // ===== Timeout / pool config tests (resilience findings #4194 / #4195 / #4229 parity) =====
        // rest-auth-java had an inverted clamp ("<= default" instead of "<= 0") that rejected any
        // merchant value tighter than the shipped default. Utility.GetPositiveIntOrDefault already
        // uses the correct "parsed > 0" check, so no production fix is needed here - these tests
        // pin that behavior so a future change to GetPositiveIntOrDefault can't silently reintroduce
        // the same bug in this SDK.

        [Test]
        public void TighterTimeoutThanDefaultIsHonored()
        {
            var configurationDictionary = BaseConfigDictionary();
            configurationDictionary["timeout"] = "3000";

            var config = new MerchantConfig(configurationDictionary);

            Assert.AreEqual("3000", config.TimeOut);
        }

        [Test]
        public void ZeroTimeoutFallsBackToDefault()
        {
            var configurationDictionary = BaseConfigDictionary();
            configurationDictionary["timeout"] = "0";

            var config = new MerchantConfig(configurationDictionary);

            Assert.AreEqual(Constants.DEFAULT_TIME_OUT, config.TimeOut);
        }

        [Test]
        public void NegativeTimeoutFallsBackToDefault()
        {
            var configurationDictionary = BaseConfigDictionary();
            configurationDictionary["timeout"] = "-5";

            var config = new MerchantConfig(configurationDictionary);

            Assert.AreEqual(Constants.DEFAULT_TIME_OUT, config.TimeOut);
        }

        [Test]
        public void UnconfiguredTimeoutUsesDefault()
        {
            var configurationDictionary = BaseConfigDictionary();
            configurationDictionary["timeout"] = "";

            var config = new MerchantConfig(configurationDictionary);

            Assert.AreEqual(Constants.DEFAULT_TIME_OUT, config.TimeOut);
        }

        [Test]
        public void DefaultTimeoutIsPaymentSized()
        {
            // Resilience fix (#4194/#4229): pins the shipped default itself. 100000ms (100s) let a
            // vendor brown-out hold a merchant thread 10-100x past its own request deadline; this
            // guards against that regressing back in, independent of the override/fallback logic
            // covered by the other timeout tests above.
            Assert.AreEqual("12000", Constants.DEFAULT_TIME_OUT);
        }

        [Test]
        public void TighterMaxConnectionPoolSizeThanDefaultIsHonored()
        {
            var configurationDictionary = BaseConfigDictionary();
            configurationDictionary["maxConnectionPoolSize"] = "10";

            var config = new MerchantConfig(configurationDictionary);

            Assert.AreEqual("10", config.MaxConnectionPoolSize);
        }

        [Test]
        public void ZeroMaxConnectionPoolSizeFallsBackToDefault()
        {
            var configurationDictionary = BaseConfigDictionary();
            configurationDictionary["maxConnectionPoolSize"] = "0";

            var config = new MerchantConfig(configurationDictionary);

            Assert.AreEqual(Constants.DefaultMaxConnectionPoolSize, config.MaxConnectionPoolSize);
        }

        [Test]
        public void UnconfiguredMaxConnectionPoolSizeUsesDefault()
        {
            var configurationDictionary = BaseConfigDictionary();

            var config = new MerchantConfig(configurationDictionary);

            Assert.AreEqual(Constants.DefaultMaxConnectionPoolSize, config.MaxConnectionPoolSize);
        }

        [Test]
        public void TighterKeepAliveTimeThanDefaultIsHonored()
        {
            var configurationDictionary = BaseConfigDictionary();
            configurationDictionary["keepAliveTime"] = "60000";

            var config = new MerchantConfig(configurationDictionary);

            Assert.AreEqual("60000", config.KeepAliveTime);
        }

        [Test]
        public void ZeroKeepAliveTimeFallsBackToDefault()
        {
            var configurationDictionary = BaseConfigDictionary();
            configurationDictionary["keepAliveTime"] = "0";

            var config = new MerchantConfig(configurationDictionary);

            Assert.AreEqual(Constants.DefaultKeepAliveTime, config.KeepAliveTime);
        }

        [Test]
        public void UnconfiguredKeepAliveTimeUsesDefault()
        {
            var configurationDictionary = BaseConfigDictionary();

            var config = new MerchantConfig(configurationDictionary);

            Assert.AreEqual(Constants.DefaultKeepAliveTime, config.KeepAliveTime);
        }
    }
}
