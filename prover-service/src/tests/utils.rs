// Copyright (c) Aptos Foundation

use crate::tests::types::{DefaultTestJWKKeyPair, TestJWKKeyPair};
use anyhow::anyhow;
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rsa::{KeyPair as AwsRsaKeyPair, KeySize};
use aws_lc_rs::signature::KeyPair;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use num_bigint::BigUint;

/// A simple RSA public key representation (for testing)
#[derive(Debug, PartialEq, Eq)]
pub struct RsaPublicKey {
    modulus: BigUint,
}

impl RsaPublicKey {
    /// Returns the modulus as a base64 string
    pub fn as_mod_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.modulus.to_bytes_be())
    }
}

/// A simple RSA private key representation (for testing)
pub struct RsaPrivateKey {
    internal_private_key: AwsRsaKeyPair,
}

impl RsaPrivateKey {
    /// Generates a new 2048-bit RSA private key (with standard public exponent 65537)
    pub fn new_2048() -> anyhow::Result<Self> {
        let internal_private_key = AwsRsaKeyPair::generate(KeySize::Rsa2048)
            .map_err(|err| anyhow!("Failed to generate RSA keypair: {:?}", err))?;
        Ok(Self {
            internal_private_key,
        })
    }

    /// Returns the encoding key for this private key (for JWT signing)
    pub fn as_encoding_key(&self) -> jsonwebtoken::EncodingKey {
        let pkcs8_der: Pkcs8V1Der<'static> = self.internal_private_key.as_der().unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(pkcs8_der.as_ref())
        );
        jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap()
    }
}

impl From<&RsaPrivateKey> for RsaPublicKey {
    fn from(value: &RsaPrivateKey) -> Self {
        RsaPublicKey {
            modulus: BigUint::from_bytes_be(
                value
                    .internal_private_key
                    .public_key()
                    .modulus()
                    .big_endian_without_leading_zero(),
            ),
        }
    }
}

/// Generates a test JWK keypair
pub fn generate_test_jwk_keypair() -> impl TestJWKKeyPair {
    generate_test_jwk_keypair_with_kid("test-rsa")
}

/// Generates a test JWK keypair with the given KID
pub fn generate_test_jwk_keypair_with_kid(kid: &str) -> impl TestJWKKeyPair {
    DefaultTestJWKKeyPair::new_with_kid(kid).unwrap()
}
