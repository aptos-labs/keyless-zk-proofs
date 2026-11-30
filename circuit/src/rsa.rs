// Copyright (c) Aptos Foundation

use crate::TestCircuitHandle;
use aptos_keyless_common::input_processing::{
    circuit_config::CircuitConfig, circuit_input_signals::CircuitInputSignals,
};
use aptos_logger::info;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256};
use num_bigint::BigUint;
use rand::{rng, RngExt};
use sha2::{Digest, Sha256};
use std::convert::TryInto;

#[test]
fn rsa_verify_should_pass_with_valid_input() {
    common(|_, _, _| {}, true)
}

#[test]
fn rsa_verify_should_fail_with_invalid_signature() {
    common(
        |sig_limbs, _, _| {
            flip_random_bit(sig_limbs);
        },
        false,
    );
}

#[test]
fn rsa_verify_should_fail_with_invalid_modulus() {
    common(
        |_, modulus_limbs, _| {
            flip_random_bit(modulus_limbs);
        },
        false,
    );
}

#[test]
fn rsa_verify_should_fail_with_invalid_hased_msg() {
    common(
        |_, _, hashed_msg_limbs| {
            flip_random_bit(hashed_msg_limbs);
        },
        false,
    );
}

fn common<F: Fn(&mut Vec<u64>, &mut Vec<u64>, &mut Vec<u64>)>(
    update_signals: F,
    witness_gen_should_pass: bool,
) {
    // Default #iterations to 1 but allow customization.
    let num_iterations = std::env::var("NUM_ITERATIONS")
        .unwrap_or("1".to_string())
        .parse::<usize>()
        .unwrap_or(1);

    let circuit = TestCircuitHandle::new("rsa_verify_test.circom").unwrap();
    let mut rng = rng();
    let sys_rng = SystemRandom::new();

    for i in 0..num_iterations {
        info!("Iteration {i} starts. Generate RSA key pairs.");
        let key_pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let modulus = BigUint::from_bytes_be(
            key_pair
                .public_key()
                .modulus()
                .big_endian_without_leading_zero(),
        );
        info!("Key pair generated, n={:?}.", modulus);
        let mut modulus_limbs = modulus.to_u64_digits();

        info!("Generate a random message.");
        let msg_len: usize = rng.random_range(0..9999);
        let message: Vec<u8> = vec![0; msg_len];

        info!("Message generated, msg_hex={}", hex::encode(&message));
        let mut hasher = Sha256::new();
        hasher.update(&message);
        let hashed_msg = hasher.finalize().to_vec();

        let mut hashed_msg_limbs: Vec<u64> = hashed_msg
            .chunks(8)
            .map(|bytes| bytes.try_into())
            .collect::<Result<Vec<[u8; 8]>, _>>()
            .unwrap()
            .into_iter()
            .map(u64::from_be_bytes)
            .rev()
            .collect();

        let mut signature_bytes = vec![0u8; key_pair.public_modulus_len()];
        key_pair
            .sign(&RSA_PKCS1_SHA256, &sys_rng, &message, &mut signature_bytes)
            .unwrap();
        let signature = BigUint::from_bytes_be(&signature_bytes);
        let mut signature_limbs = signature.to_u64_digits();

        let config = CircuitConfig::new();

        update_signals(
            &mut signature_limbs,
            &mut modulus_limbs,
            &mut hashed_msg_limbs,
        );

        let circuit_input_signals = CircuitInputSignals::new()
            .limbs_input("sign", signature_limbs.as_slice())
            .limbs_input("modulus", modulus_limbs.as_slice())
            .limbs_input("hashed", hashed_msg_limbs.as_slice())
            .pad(&config)
            .unwrap();
        let result = circuit.gen_witness(circuit_input_signals);
        assert_eq!(witness_gen_should_pass, result.is_ok());
    }
}

fn flip_random_bit(limbs: &mut [u64]) {
    let mut rng = rng();
    let limb_idx = rng.random_range(0..limbs.len());
    let bit_idx = rng.random_range(0..64);
    *limbs.get_mut(limb_idx).unwrap() ^= 1_u64 << bit_idx;
}
