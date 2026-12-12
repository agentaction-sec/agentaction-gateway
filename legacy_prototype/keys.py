"""Cryptographic key provider and tenant key isolation for AgentAction Gateway."""

import asyncio
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from exceptions import KeyProviderError, TenantIsolationError
from logging_setup import get_logger

logger = get_logger(__name__)


class KeyProvider(ABC):
    """Abstract asynchronous interface for tenant-isolated cryptographic key management."""

    @abstractmethod
    async def get_agent_public_key(self, tenant_id: str) -> rsa.RSAPublicKey:
        """Retrieve the RSA public key used to verify agent JWTs for a specific tenant."""

    @abstractmethod
    async def get_gateway_private_key(self, tenant_id: str) -> rsa.RSAPrivateKey:
        """Retrieve the RSA private key used to sign approval tokens for a specific tenant."""

    @abstractmethod
    async def get_gateway_public_key(self, tenant_id: str) -> rsa.RSAPublicKey:
        """Retrieve the RSA public key used to verify gateway approval tokens for a tenant."""

    @abstractmethod
    async def get_audit_signing_key(self, tenant_id: str) -> bytes:
        """Retrieve tenant-scoped symmetric key material used for audit record HMAC integrity."""

    @abstractmethod
    async def get_key_id(self, tenant_id: str) -> str:
        """Retrieve the active key identifier (kid) for the tenant's gateway keypair."""

    @abstractmethod
    async def validate_tenant_keys(self, tenant_id: str) -> bool:
        """Verify the integrity, format, and pair consistency of cryptographic keys."""


class LocalFileKeyProvider(KeyProvider):
    """
    Tenant-isolated key provider loading RSA keypairs and audit secrets from local filesystem.
    
    Structure within key_dir:
      <key_dir>/<tenant_id>/agent_public.pem
      <key_dir>/<tenant_id>/gateway_private.pem
      <key_dir>/<tenant_id>/gateway_public.pem
      <key_dir>/<tenant_id>/audit_hmac.key
    """

    def __init__(self, key_dir: Path) -> None:
        self.key_dir = key_dir
        self._lock = asyncio.Lock()
        self._agent_pub_keys: Dict[str, rsa.RSAPublicKey] = {}
        self._gw_priv_keys: Dict[str, rsa.RSAPrivateKey] = {}
        self._gw_pub_keys: Dict[str, rsa.RSAPublicKey] = {}
        self._audit_keys: Dict[str, bytes] = {}
        self._key_ids: Dict[str, str] = {}

    def register_in_memory_tenant(
        self,
        tenant_id: str,
        agent_public_key: rsa.RSAPublicKey,
        gateway_private_key: rsa.RSAPrivateKey,
        gateway_public_key: rsa.RSAPublicKey,
        audit_key: bytes,
        key_id: Optional[str] = None,
    ) -> None:
        """Register pre-loaded or mock keys directly into memory (useful for testing and bootstrapping)."""
        self._agent_pub_keys[tenant_id] = agent_public_key
        self._gw_priv_keys[tenant_id] = gateway_private_key
        self._gw_pub_keys[tenant_id] = gateway_public_key
        self._audit_keys[tenant_id] = audit_key
        self._key_ids[tenant_id] = key_id or f"{tenant_id}-key-v1"

    async def _load_tenant_files_if_needed(self, tenant_id: str) -> None:
        """Asynchronously load tenant key files from disk with threadpool isolation."""
        if tenant_id in self._agent_pub_keys and tenant_id in self._gw_priv_keys:
            return

        async with self._lock:
            if tenant_id in self._agent_pub_keys and tenant_id in self._gw_priv_keys:
                return

            tenant_path = self.key_dir / tenant_id
            if not tenant_path.is_dir():
                raise TenantIsolationError(
                    message=f"No cryptographic credentials provisioned for tenant '{tenant_id}'.",
                    code="tenant_keys_not_found",
                )

            def _read_and_parse() -> None:
                agent_pub_file = tenant_path / "agent_public.pem"
                gw_priv_file = tenant_path / "gateway_private.pem"
                gw_pub_file = tenant_path / "gateway_public.pem"
                audit_file = tenant_path / "audit_hmac.key"

                if not agent_pub_file.exists() or not gw_priv_file.exists():
                    raise KeyProviderError(
                        message=f"Missing essential key files in '{tenant_path}'.",
                        code="missing_key_files",
                    )

                try:
                    agent_pub = serialization.load_pem_public_key(agent_pub_file.read_bytes())
                    if not isinstance(agent_pub, rsa.RSAPublicKey):
                        raise KeyProviderError("Agent public key must be RSA format")
                    self._agent_pub_keys[tenant_id] = agent_pub
                except Exception as exc:
                    raise KeyProviderError(f"Failed to load agent public key: {exc}") from exc

                try:
                    gw_priv = serialization.load_pem_private_key(
                        gw_priv_file.read_bytes(),
                        password=None,
                    )
                    if not isinstance(gw_priv, rsa.RSAPrivateKey):
                        raise KeyProviderError("Gateway private key must be RSA format")
                    self._gw_priv_keys[tenant_id] = gw_priv
                except Exception as exc:
                    raise KeyProviderError(f"Failed to load gateway private key: {exc}") from exc

                if gw_pub_file.exists():
                    try:
                        gw_pub = serialization.load_pem_public_key(gw_pub_file.read_bytes())
                        if not isinstance(gw_pub, rsa.RSAPublicKey):
                            raise KeyProviderError("Gateway public key must be RSA format")
                        self._gw_pub_keys[tenant_id] = gw_pub
                    except Exception as exc:
                        raise KeyProviderError(f"Failed to load gateway public key: {exc}") from exc
                else:
                    self._gw_pub_keys[tenant_id] = gw_priv.public_key()

                if audit_file.exists():
                    self._audit_keys[tenant_id] = audit_file.read_bytes().strip()
                else:
                    self._audit_keys[tenant_id] = f"default-audit-secret-{tenant_id}".encode("utf-8")

                self._key_ids[tenant_id] = f"{tenant_id}-key-v1"

            await asyncio.to_thread(_read_and_parse)

    async def get_agent_public_key(self, tenant_id: str) -> rsa.RSAPublicKey:
        await self._load_tenant_files_if_needed(tenant_id)
        if tenant_id not in self._agent_pub_keys:
            raise TenantIsolationError(f"No agent public key available for tenant '{tenant_id}'")
        return self._agent_pub_keys[tenant_id]

    async def get_gateway_private_key(self, tenant_id: str) -> rsa.RSAPrivateKey:
        await self._load_tenant_files_if_needed(tenant_id)
        if tenant_id not in self._gw_priv_keys:
            raise TenantIsolationError(f"No gateway private key available for tenant '{tenant_id}'")
        return self._gw_priv_keys[tenant_id]

    async def get_gateway_public_key(self, tenant_id: str) -> rsa.RSAPublicKey:
        await self._load_tenant_files_if_needed(tenant_id)
        if tenant_id not in self._gw_pub_keys:
            raise TenantIsolationError(f"No gateway public key available for tenant '{tenant_id}'")
        return self._gw_pub_keys[tenant_id]

    async def get_audit_signing_key(self, tenant_id: str) -> bytes:
        await self._load_tenant_files_if_needed(tenant_id)
        if tenant_id not in self._audit_keys:
            raise TenantIsolationError(f"No audit signing key available for tenant '{tenant_id}'")
        return self._audit_keys[tenant_id]

    async def get_key_id(self, tenant_id: str) -> str:
        await self._load_tenant_files_if_needed(tenant_id)
        return self._key_ids.get(tenant_id, f"{tenant_id}-key-v1")

    async def validate_tenant_keys(self, tenant_id: str) -> bool:
        """Verify that private and public keys form a matching, operational RSA keypair."""
        priv_key = await self.get_gateway_private_key(tenant_id)
        pub_key = await self.get_gateway_public_key(tenant_id)

        test_payload = b"agent-action-gateway-keypair-verification"

        def _test_pair() -> bool:
            sig = priv_key.sign(
                test_payload,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            try:
                pub_key.verify(
                    sig,
                    test_payload,
                    padding.PKCS1v15(),
                    hashes.SHA256(),
                )
                return True
            except InvalidSignature:
                return False

        valid = await asyncio.to_thread(_test_pair)
        if not valid:
            raise KeyProviderError(
                message=f"Gateway keypair verification failed for tenant '{tenant_id}'.",
                code="invalid_keypair",
            )
        return True
