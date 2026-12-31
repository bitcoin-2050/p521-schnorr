/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The answers of the library in words, to print or to log. Add src/p521_schnorr_status_text.c to your program;
 * nothing else needs it.
 */
#ifndef BITCOIN2050_P521_SCHNORR_STATUS_TEXT_H
#define BITCOIN2050_P521_SCHNORR_STATUS_TEXT_H

#include "p521_schnorr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* What an answer says, in one line of plain English without a full stop: "a secret key has 66 bytes". The text is
 * a constant of the program: never free it. It names no value of the refusal: those are in
 * p521_schnorr_error_detail, whose `cause` has a text too. The answers of the modules are there whether or not the
 * library has them. A number that is no status gives a text as well, never NULL. */
const char *p521_schnorr_status_text(p521_schnorr_status status);

#ifdef __cplusplus
}
#endif

#endif
