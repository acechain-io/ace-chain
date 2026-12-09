/// A mintable 6-decimal fungible asset standing in for USDC in local tests.
module test_usdc::test_usdc {
    use std::option;
    use std::signer;
    use std::string;
    use aptos_framework::fungible_asset::{Self, Metadata, MintRef};
    use aptos_framework::object::{Self, Object};
    use aptos_framework::primary_fungible_store;

    const SEED: vector<u8> = b"TEST_USDC";
    const E_NOT_ADMIN: u64 = 1;

    struct Admin has key {
        mint_ref: MintRef,
    }

    fun init_module(admin: &signer) {
        let constructor = &object::create_named_object(admin, SEED);
        primary_fungible_store::create_primary_store_enabled_fungible_asset(
            constructor, option::none(), string::utf8(b"Test USDC"), string::utf8(b"TUSDC"), 6,
            string::utf8(b""), string::utf8(b""),
        );
        let mint_ref = fungible_asset::generate_mint_ref(constructor);
        move_to(&object::generate_signer(constructor), Admin { mint_ref });
    }

    #[view]
    public fun metadata(): Object<Metadata> {
        object::address_to_object<Metadata>(object::create_object_address(&@test_usdc, SEED))
    }

    public entry fun mint(admin: &signer, to: address, amount: u64) acquires Admin {
        assert!(signer::address_of(admin) == @test_usdc, E_NOT_ADMIN);
        let mint_ref = &borrow_global<Admin>(object::object_address(&metadata())).mint_ref;
        primary_fungible_store::mint(mint_ref, to, amount);
    }
}
