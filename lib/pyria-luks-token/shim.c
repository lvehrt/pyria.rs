/* libcryptsetup-token-pyria-hybrid.so: versioned entry points that
 * libcryptsetup finds with dlvsym(..., "CRYPTSETUP_TOKEN_1.0"), forwarding
 * to the Rust implementation in libpyria_luks_token.so. Linked with
 * token.map; see nix/workspace.nix. */
#include <stddef.h>

struct crypt_device;

int pyria_token_open_pin(struct crypt_device *, int, const char *, size_t, char **, size_t *, void *);
int pyria_token_open(struct crypt_device *, int, char **, size_t *, void *);
void pyria_token_buffer_free(void *, size_t);
int pyria_token_validate(struct crypt_device *, const char *);
void pyria_token_dump(struct crypt_device *, const char *);
const char *pyria_token_version(void);

int cryptsetup_token_open_pin(struct crypt_device *cd, int token, const char *pin, size_t pin_size,
                              char **buffer, size_t *buffer_len, void *usrptr)
{
	return pyria_token_open_pin(cd, token, pin, pin_size, buffer, buffer_len, usrptr);
}

int cryptsetup_token_open(struct crypt_device *cd, int token, char **buffer, size_t *buffer_len, void *usrptr)
{
	return pyria_token_open(cd, token, buffer, buffer_len, usrptr);
}

void cryptsetup_token_buffer_free(void *buffer, size_t buffer_len)
{
	pyria_token_buffer_free(buffer, buffer_len);
}

int cryptsetup_token_validate(struct crypt_device *cd, const char *json)
{
	return pyria_token_validate(cd, json);
}

void cryptsetup_token_dump(struct crypt_device *cd, const char *json)
{
	pyria_token_dump(cd, json);
}

const char *cryptsetup_token_version(void)
{
	return pyria_token_version();
}
