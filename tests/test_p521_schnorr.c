/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tests of the library. This file includes the library's own source to reach its internal
 * functions, then the test files. The name of a test starts with what it proves
 * (CONTRIBUTING.md). Usage: test_p521_schnorr [part of the names of the tests to run]
 */

/* The search of the stack (test_secrets.h) chooses the stack of a thread. */
#if defined(__unix__) || defined(__APPLE__)
#define _XOPEN_SOURCE 700
#endif

#include "support/library_source.h"

#include "support/test_framework.h"
#include "test_arithmetic.h"
#include "test_batch.h"
#include "test_command_line.h"
#include "test_processor.h"
#include "test_secrets.h"
#include "test_signatures.h"
#include "test_support.h"

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_wide_products_equal_values_computed_by_hand),
        TEST_CASE(test_passing_shake256_of_the_empty_string_is_the_published_value),
        TEST_CASE(test_passing_hashes_frame_their_fields_like_the_reference),
        TEST_CASE(test_passing_field_identities_hold_on_random_elements),
        TEST_CASE(test_passing_scalar_reduction_maps_multiples_of_n_to_their_rest),
        TEST_CASE(test_passing_a_draw_keeps_its_low_521_bits),
        TEST_CASE(test_passing_generator_and_its_multiples_are_on_the_curve),
        TEST_CASE(test_passing_every_signature_of_the_reference_is_accepted),
        TEST_CASE(test_passing_keys_and_signatures_of_the_reference_are_reproduced),
        TEST_CASE(test_passing_generated_signatures_verify),
        TEST_CASE(test_passing_a_valid_batch_is_accepted),
        TEST_CASE(test_passing_probe_arguments_take_a_count_and_a_seed),
        TEST_CASE(test_breaking_minus_one_has_no_square_root),
        TEST_CASE(test_breaking_field_bytes_at_or_above_p_are_refused),
        TEST_CASE(test_breaking_scalar_bytes_at_or_above_n_are_refused),
        TEST_CASE(test_breaking_fast_addition_of_a_point_to_itself_leaves_z_zero),
        TEST_CASE(test_breaking_every_signature_of_the_draft_before_is_refused),
        TEST_CASE(test_breaking_each_signature_refusal_has_its_status),
        TEST_CASE(test_breaking_one_byte_too_many_is_refused),
        TEST_CASE(test_breaking_the_opposite_of_the_nonce_point_fails_the_equation),
        TEST_CASE(test_breaking_a_response_of_exactly_n_is_refused),
        TEST_CASE(test_neutral_the_line_ends_of_windows_change_nothing),
        TEST_CASE(test_neutral_a_response_of_zero_goes_to_the_equation),
        TEST_CASE(test_breaking_each_key_refusal_has_its_status),
        TEST_CASE(test_breaking_a_refusal_zeroes_the_key_that_was_there),
        TEST_CASE(test_breaking_no_refusal_leaves_the_public_key_that_was_there),
        TEST_CASE(test_breaking_a_key_off_the_curve_is_refused),
        TEST_CASE(test_breaking_a_refused_or_cleared_key_neither_verifies_nor_signs),
        TEST_CASE(test_breaking_a_damaged_key_gives_no_signature),
        TEST_CASE(test_breaking_a_bit_lost_in_the_bytes_of_the_public_key_gives_no_signature),
        TEST_CASE(test_breaking_the_number_of_a_signature_is_refused_before_its_point),
        TEST_CASE(test_breaking_a_product_that_is_off_the_curve_is_not_given),
        TEST_CASE(test_breaking_a_spoiled_sum_equals_no_point),
        TEST_CASE(test_breaking_the_check_of_the_signer_refuses_what_its_point_does_not_give),
        TEST_CASE(test_breaking_a_fault_in_the_bytes_of_r_before_they_are_hashed_gives_no_signature),
        TEST_CASE(test_derived_the_check_of_the_signer_agrees_with_the_verifier),
        TEST_CASE(test_breaking_every_bit_flip_of_a_signature_is_refused),
        TEST_CASE(test_breaking_the_first_invalid_signature_is_named_with_its_error),
        TEST_CASE(test_breaking_two_errors_that_cancel_are_caught),
        TEST_CASE(test_breaking_empty_batches_and_failing_weight_sources_are_refused),
        TEST_CASE(test_breaking_a_small_or_misaligned_scratch_space_is_refused),
        TEST_CASE(test_breaking_a_key_never_read_is_named_in_a_batch),
        TEST_CASE(test_breaking_what_cannot_be_read_costs_no_weight),
        TEST_CASE(test_breaking_mistyped_or_out_of_bounds_arguments_get_their_status),
        TEST_CASE(test_neutral_the_seven_high_bits_of_a_draw_change_nothing),
        TEST_CASE(test_neutral_absorbing_in_pieces_equals_absorbing_at_once),
        TEST_CASE(test_neutral_limbs_at_the_edge_of_their_bound_stay_tight),
        TEST_CASE(test_neutral_multiples_of_p_are_zero_and_even),
        TEST_CASE(test_neutral_a_number_written_as_p_but_for_one_byte_is_below_p),
        TEST_CASE(test_neutral_the_excess_of_the_top_limb_onto_a_full_limb_is_carried),
        TEST_CASE(test_neutral_a_result_may_replace_an_input),
        TEST_CASE(test_neutral_adding_infinity_changes_nothing),
        TEST_CASE(test_neutral_signing_is_deterministic_for_given_auxiliary_bytes),
        TEST_CASE(test_neutral_an_empty_message_may_be_null),
        TEST_CASE(test_neutral_a_key_of_zeroes_is_a_point_and_signs_nothing),
        TEST_CASE(test_neutral_a_success_clears_the_detail),
        TEST_CASE(test_neutral_small_batches_are_verified_one_by_one_without_weights),
        TEST_CASE(test_neutral_absent_or_refused_arguments_keep_the_defaults),
        TEST_CASE(test_inverse_inversion_and_square_root_undo_their_operation),
        TEST_CASE(test_passing_the_inversion_of_the_signer_equals_the_one_by_fermat),
        TEST_CASE(test_breaking_zero_has_no_inverse_and_the_inversion_of_the_signer_gives_zero),
        TEST_CASE(test_neutral_the_inversion_of_the_signer_reads_the_value_and_not_the_limbs),
        TEST_CASE(test_inverse_inverting_twice_by_the_signer_gives_the_element_back),
        TEST_CASE(test_derived_an_element_times_the_inverse_of_the_signer_is_one),
        TEST_CASE(test_inverse_scalar_negation_and_addition_cancel),
        TEST_CASE(test_inverse_secret_multiplication_equals_the_public_one),
        TEST_CASE(test_derived_the_secrets_whose_last_addition_is_a_doubling_give_their_points),
        TEST_CASE(test_inverse_wnaf_digits_sum_back_to_the_number),
        TEST_CASE(test_inverse_public_key_parse_then_serialize_keeps_the_bytes),
        TEST_CASE(test_inverse_a_split_signature_joins_back),
        TEST_CASE(test_inverse_repeated_keys_merge_and_the_batch_still_holds),
        TEST_CASE(test_inverse_a_seed_printed_by_a_probe_reads_back_to_itself),
        TEST_CASE(test_derived_wide_sums_carry_between_their_words),
        TEST_CASE(test_derived_curve_limbs_equal_the_published_bytes),
        TEST_CASE(test_derived_order_and_complement_add_up_to_two_to_the_521),
        TEST_CASE(test_derived_keccak_constants_follow_the_fips_202_algorithms),
        TEST_CASE(test_derived_the_longest_reduction_equals_a_product),
        TEST_CASE(test_derived_tables_hold_the_odd_multiples_they_claim),
        TEST_CASE(test_derived_degenerate_inputs_fall_back_to_the_checked_path),
        TEST_CASE(test_derived_the_header_and_the_build_give_the_same_version),
        TEST_CASE(test_derived_valid_batches_pass_on_the_fast_path),
        TEST_CASE(test_derived_a_batch_of_exactly_64_goes_through_the_equation),
        TEST_CASE(test_derived_the_last_digit_of_the_signer_is_always_one),
        TEST_CASE(test_derived_keys_that_follow_each_other_have_the_same_sum),
        TEST_CASE(test_derived_a_sum_that_meets_the_next_window_is_right),
        TEST_CASE(test_derived_every_bucket_window_gives_the_same_sum),
        TEST_CASE(test_derived_the_scratch_space_never_wraps),
        TEST_CASE(test_derived_wiping_zeroes_every_byte_and_no_other),
        TEST_CASE(test_derived_clearing_a_secret_key_zeroes_every_byte),
        TEST_CASE(test_derived_decimal_and_hexadecimal_spellings_give_the_same_bounds),
#ifdef TEST_ASKS_THE_PROCESSOR
        TEST_CASE(test_passing_the_processor_answers_as_it_does_to_the_compiler),
        TEST_CASE(test_neutral_asking_the_processor_gives_rbx_back),
#endif
#ifdef TEST_CAN_SEARCH_THE_STACK
        TEST_CASE(test_neutral_a_function_that_does_nothing_uses_no_stack_and_leaves_nothing),
        TEST_CASE(test_derived_signing_leaves_no_secret_on_its_stack),
        TEST_CASE(test_derived_reading_a_secret_key_leaves_none_of_it_on_its_stack),
        TEST_CASE(test_derived_a_failed_signature_leaves_no_trace),
        TEST_CASE(test_derived_the_cleaned_stack_is_larger_than_the_used_one),
        TEST_CASE(test_breaking_the_search_finds_a_secret_left_behind),
        TEST_CASE(test_breaking_the_search_finds_a_secret_left_in_a_register),
#if TEST_READS_REGISTERS
        TEST_CASE(test_neutral_a_function_starts_without_what_the_test_holds_in_its_registers),
#endif
        TEST_CASE(test_derived_wiping_and_clearing_zero_the_registers),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("p521_schnorr", cases, TEST_CASE_COUNT(cases), filter);
}
