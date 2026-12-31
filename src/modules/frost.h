/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The functions of p521_schnorr_frost.h: RFC 9591 with a suite of ours, FROST(P-521, SHAKE256), written after
 * its section 6.6 and described in docs/frost.md. D is the hash of transcript.h under the profile
 * "bitcoin2050/p521-frost/v1":
 *
 *   H1(m) = the scalar of D(66, "rho", m)         H3(m) = the scalar of D(66, "nonce", m)
 *   H4(m) = D(64, "msg", m)                       H5(m) = D(64, "com", m)
 *   H2    = the challenge of an ordinary signature, so that p521_schnorr_verify checks the result
 *
 *   f(x)  = a_0 + a_1 x + ... + a_(t-1) x^(t-1): the key of the group is a_0, the share of a member f(i)
 *   C_j   = a_j G: the commitment;  Y_i = the sum of i^j C_j = f(i) G
 *   d, e  = H3(32 random bytes || S(f(i))), twice;  D_i = d_i G,  E_i = e_i G
 *   rho_i = H1(C(Q) || H4(message) || H5(list) || S(i)),  list = S(i) || C(D_i) || C(E_i) for each signer
 *   R     = the sum of D_i + rho_i E_i;  c = the challenge
 *   z_i   = d_i + rho_i e_i + c l_i f(i),  l_i the factor of interpolation.h
 *   z     = the sum of the z_i
 *
 * A key created together: each member j deals its own polynomial f_j, with the commitment C_jk = a_jk G.
 *
 *   M_j   = D(64, "possession", terms || U16(j) || C(C_j0) || ... || C(C_j(t-1)))
 *   proof = the ordinary signature of M_j by a_j0;  terms = context || U16(t) || U16(n)
 *   C_k   = the sum of C_jk: the commitment of the group;  f(i) = the sum of f_j(i)
 *   transcript = D(64, "transcript", terms || C(C_10) || ... || proof of 1 || C(C_20) || ... || proof of n)
 */
#ifndef P521_MODULE_FROST_H
#define P521_MODULE_FROST_H

#include "frost_creation.h"
#include "frost_group.h"
#include "frost_nonce.h"
#include "frost_session.h"

#endif
