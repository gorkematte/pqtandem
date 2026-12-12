/* Read liboqs public descriptor fields using the installed build's headers. */
#include <oqs/oqs.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

EXPORT const char *pqtandem_header_version(void) {
    return OQS_VERSION_TEXT;
}

EXPORT const char *pqtandem_kem_info(const OQS_KEM *kem, size_t *lengths) {
    lengths[0] = kem->length_public_key;
    lengths[1] = kem->length_secret_key;
    lengths[2] = kem->length_ciphertext;
    lengths[3] = kem->length_shared_secret;
    return kem->alg_version;
}

EXPORT const char *pqtandem_signature_info(const OQS_SIG *sig, size_t *lengths) {
    lengths[0] = sig->length_public_key;
    lengths[1] = sig->length_secret_key;
    lengths[2] = sig->length_signature;
    return sig->alg_version;
}

#ifdef OQS_SIG_STATEFUL_H
EXPORT const char *pqtandem_stateful_signature_info(const OQS_SIG_STFL *sig, size_t *lengths) {
    lengths[0] = sig->length_public_key;
    lengths[1] = sig->length_signature;
    return sig->alg_version;
}
#endif
