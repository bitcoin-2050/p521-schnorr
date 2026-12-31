/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Writes src/precomputed_tables.h: the multiples of G that verification and signing read, computed
 * with the library's own arithmetic. A test runs this program again and compares its output with
 * the file.
 *
 *   generate_tables > src/precomputed_tables.h
 */
#include <stdio.h>
#include <stdlib.h>

#include "../src/field.h"
#include "../src/point.h"
#include "../src/table_layout.h"
#include "../src/modules/affine_form.h"

static void print_coordinate(const p521_field_element *coordinate) {
    uint64_t limbs[P521_LIMB_COUNT];
    p521_field_canonical_limbs(limbs, coordinate);
    printf("{{");
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        printf("%sUINT64_C(0x%015llx)", i == 0 ? "" : ", ", (unsigned long long)limbs[i]);
    }
    printf("}}");
}

static void double_repeatedly(p521_jacobian_point *point, unsigned count) {
    for (unsigned i = 0; i < count; i++) {
        p521_jacobian_double(point, point);
    }
}

/* Prints P, 3P, 5P and so on, `entry_count` points; returns 0 if one were infinity. */
static int print_odd_multiples(const p521_jacobian_point *base, size_t entry_count) {
    p521_jacobian_point multiple;
    p521_jacobian_copy(&multiple, base);
    p521_jacobian_point twice;
    p521_jacobian_double(&twice, base);
    for (size_t i = 0; i < entry_count; i++) {
        p521_affine_point point;
        if (!p521_jacobian_to_affine(&point, &multiple)) {
            return 0;
        }
        printf("    {");
        print_coordinate(&point.x_coordinate);
        printf(", ");
        print_coordinate(&point.y_coordinate);
        printf("},\n");
        p521_jacobian_add_checked(&multiple, &multiple, &twice);
    }
    return 1;
}

static int print_verification_tables(p521_jacobian_point *base) {
    static const char *const declarations[P521_CHUNK_COUNT] = {"p521_lowest_chunk_table[P521_FULL_CHUNK_ENTRIES]",
                                                               "p521_middle_chunk_table[P521_FULL_CHUNK_ENTRIES]",
                                                               "p521_top_chunk_table[P521_TOP_CHUNK_ENTRIES]"};
    static const size_t entry_counts[P521_CHUNK_COUNT] = {P521_FULL_CHUNK_ENTRIES, P521_FULL_CHUNK_ENTRIES,
                                                          P521_TOP_CHUNK_ENTRIES};
    for (size_t chunk = 0; chunk < P521_CHUNK_COUNT; chunk++) {
        printf("static const p521_affine_point %s = {\n", declarations[chunk]);
        if (!print_odd_multiples(base, entry_counts[chunk])) {
            return 0;
        }
        printf("};\n\n");
        double_repeatedly(base, P521_CHUNK_BITS);
    }
    return 1;
}

static int print_signing_table(p521_jacobian_point *base) {
    printf("static const p521_affine_point p521_signing_table[P521_SIGNING_WINDOW_COUNT][P521_SIGNING_ENTRIES] = {\n");
    for (size_t window = 0; window < P521_SIGNING_WINDOW_COUNT; window++) {
        printf("  {\n");
        if (!print_odd_multiples(base, P521_SIGNING_ENTRIES)) {
            return 0;
        }
        printf("  },\n");
        double_repeatedly(base, P521_SIGNING_WINDOW_BITS);
    }
    printf("};\n\n");
    return 1;
}

int main(void) {
    p521_affine_point generator;
    p521_affine_generator(&generator);
    p521_jacobian_point verification_base;
    p521_affine_to_jacobian(&verification_base, &generator);
    p521_jacobian_point signing_base;
    p521_affine_to_jacobian(&signing_base, &generator);

    printf("/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */\n\n");
    printf(
        "/* Written by tools/generate_tables.c: do not edit. The multiples of G described in table_layout.h. */\n\n");
    printf("#ifndef P521_PRECOMPUTED_TABLES_H\n#define P521_PRECOMPUTED_TABLES_H\n\n");
    printf("#include \"point.h\"\n#include \"table_layout.h\"\n\n");
    if (!print_verification_tables(&verification_base) || !print_signing_table(&signing_base)) {
        fprintf(stderr, "generate_tables: a multiple of G was infinity\n");
        return EXIT_FAILURE;
    }
    printf("#endif\n");
    return ferror(stdout) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
