"""M2Crypto wrapper for the OpenSSL provider API.

Each provider uses a private OpenSSL library context so its implementations do
not affect algorithm selection in the process-wide default context. The
context is created once per provider name and kept for the life of the
process.
"""

import re
from typing import Dict, List, Optional, Tuple

from M2Crypto import EVP, X509, m2
from M2Crypto import types as C


class ProviderError(ValueError):
    """Provider-related errors."""


m2.provider_init_error(ProviderError)  # type: ignore[attr-defined]

# An OSSL_LIB_CTX is not reference counted, and every key or certificate
# created in it keeps pointing at it, as does whatever they are later copied
# or installed into (a public key extracted from a certificate, an RSA or EC
# key extracted from a PKey, a request or SSL context the key was set on).
# M2Crypto cannot know when the last such object is gone, so a context must
# never be freed once something was handed out from it. Contexts are
# therefore created once per provider name and kept for the life of the
# process.
_contexts: Dict[str, Tuple[C.OSSL_LIB_CTX, C.OSSL_PROVIDER, List[C.OSSL_PROVIDER]]] = {}


class Provider(object):
    """
    Wrapper for OpenSSL PROVIDER object.
    """

    _context: Optional[C.OSSL_LIB_CTX]
    _ptr: Optional[C.OSSL_PROVIDER]
    _supporting_providers: List[C.OSSL_PROVIDER]

    def __init__(self, _id: str):
        """
        Initialize a provider with the given provider ID.

        :param _id: A string identifying the OpenSSL provider to load.
        :raises ProviderError: If the provider fails to load.
        """
        if _id in _contexts:
            self._context, self._ptr, self._supporting_providers = _contexts[_id]
            return

        self._context = m2.provider_context_new()
        self._supporting_providers = []
        self._ptr = None
        if self._context is None:
            raise ProviderError("Failed to create an OpenSSL library context")

        try:
            # Explicitly loading any provider disables OpenSSL's automatic
            # loading of the default provider in this library context. Load
            # the providers needed for encoders, digests, and other support
            # operations alongside the requested provider.
            for name in ("default", "base"):
                if name != _id:
                    supporting_provider = m2.provider_load(self._context, name)
                    if supporting_provider is None:
                        raise ProviderError(f"Failed to load OpenSSL provider '{name}'")
                    self._supporting_providers.append(supporting_provider)

            self._ptr = m2.provider_load(self._context, _id)
            if self._ptr is None:
                raise ProviderError(f"Failed to load OpenSSL provider '{_id}'")
        except Exception:
            # Nothing has been handed out from this context yet.
            self._close()
            raise

        assert self._context is not None
        assert self._ptr is not None
        _contexts[_id] = (self._context, self._ptr, self._supporting_providers)

    def _close(self) -> None:
        """Unload the providers and free their private library context.

        Only safe while no key or certificate created in the context exists.
        """
        provider = getattr(self, "_ptr", None)
        if provider is not None:
            m2.provider_unload(provider)
            self._ptr = None

        supporting_providers = getattr(self, "_supporting_providers", [])
        while supporting_providers:
            m2.provider_unload(supporting_providers.pop())

        context = getattr(self, "_context", None)
        if context is not None:
            m2.provider_context_free(context)
            self._context = None

    def _context_ptr(self) -> C.OSSL_LIB_CTX:
        context = self._context
        if context is None:
            raise ProviderError("Provider is closed")
        return context

    def _provider_ptr(self) -> C.OSSL_PROVIDER:
        provider = self._ptr
        if provider is None:
            raise ProviderError("Provider is closed")
        return provider

    def load_key(self, uri: str) -> EVP.PKey:
        """
        Load a private or public key from a provider using the given URI.

        :param uri: A string URI specifying the key location and type.
                    The URI should include 'type=private' or 'type=public'
                    to indicate the key type.
        :return: An EVP.PKey object representing the loaded key.
        :raises ProviderError: If the URI is not a string, doesn't specify key type,
                              or if the key or card is not found.
        """
        if not isinstance(uri, str):
            raise ProviderError(f"Wrong type {type(uri)} != str for uri")

        uri_split_list = re.split(";|\\?", uri)
        if "type=private" not in uri_split_list and "type=public" not in uri_split_list:
            raise ProviderError(
                "Key URI should indicate " + "'type=private' or 'type=public'"
            )

        cptr = m2.provider_load_key(self._context_ptr(), uri)
        if not cptr:
            raise ProviderError("Key or card not found")

        return EVP.PKey(cptr, _pyfree=1)

    def load_certificate(self, uri: str) -> X509.X509:
        """
        Load a certificate from a provider using the given URI.

        :param uri: A string URI specifying the certificate location.
        :return: An X509.X509 object representing the loaded certificate.
        :raises ProviderError: If the URI is not a string or if the
                               certificate or card is not found.
        """
        if not isinstance(uri, str):
            raise ProviderError(f"Wrong type {type(uri)} != str for uri")

        cptr = m2.provider_load_certificate(self._context_ptr(), uri)
        if not cptr:
            raise ProviderError("Certificate or card not found")

        return X509.X509(cptr, _pyfree=1)

    def generate_rsa_key_pair(
        self, bits: int = 2048, exponent: int = 65537
    ) -> EVP.PKey:
        """
        Generate an RSA key pair using the provider.

        :param bits: Key length in bits (default: 2048).
        :param exponent: RSA public exponent (default: 65537).
        :return: An EVP.PKey object representing the generated RSA key pair.
        :raises ProviderError: If key generation fails.
        """
        if not isinstance(bits, int) or bits < 512:
            raise ProviderError(f"Invalid bits value: {bits}")
        if not isinstance(exponent, int) or exponent < 3:
            raise ProviderError(f"Invalid exponent value: {exponent}")

        cptr = m2.provider_generate_rsa_key_pair(
            bits, exponent, self._context_ptr(), self._provider_ptr()
        )
        if not cptr:
            raise ProviderError("Failed to generate RSA key pair")

        return EVP.PKey(cptr, _pyfree=1)

    def generate_ec_key_pair(self, curve_name: str = "prime256v1") -> EVP.PKey:
        """
        Generate an EC key pair using the provider.

        :param curve_name: Name of the elliptic curve (default: "prime256v1").
                           Common values include "prime256v1", "secp384r1", "secp521r1".
        :return: An EVP.PKey object representing the generated EC key pair.
        :raises ProviderError: If key generation fails.
        """
        if not isinstance(curve_name, str) or not curve_name:
            raise ProviderError(f"Invalid curve_name: {curve_name}")

        cptr = m2.provider_generate_ec_key_pair(
            curve_name, self._context_ptr(), self._provider_ptr()
        )
        if not cptr:
            raise ProviderError("Failed to generate EC key pair")

        return EVP.PKey(cptr, _pyfree=1)

    def destroy_key(self, uri: str, user_pin: Optional[str] = None) -> None:
        """
        Destroy a key stored in the provider.

        :param uri: A string URI specifying the key location to destroy.
        :param user_pin: Optional user PIN for authentication (default: None).
        :raises ProviderError: If the URI is not a string.
        :raises NotImplementedError: Key destruction is provider-specific and is not
                                     implemented by M2Crypto.
        """
        if not isinstance(uri, str):
            raise ProviderError(f"Wrong type {type(uri)} != str for uri")

        raise NotImplementedError(
            "Provider key destruction is provider-specific and is not implemented"
        )
