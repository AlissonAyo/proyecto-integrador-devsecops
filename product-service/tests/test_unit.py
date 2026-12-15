"""Unit tests: pure logic, no database and no HTTP."""

import asyncio
import uuid
from decimal import Decimal

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.core.audit import diff_changes, snapshot
from app.core.request_context import resolve_client_ip, resolve_request_id
from app.models.product import Product
from app.schemas.auth import AuthenticatedUser
from app.schemas.category import CategoryCreate, CategoryUpdate
from app.schemas.product import ProductCreate, ProductUpdate
from app.security.dependencies import require_roles

from tests.factories import category_payload, product_payload

pytestmark = pytest.mark.unit


# ---------- request_context ----------


def test_request_id_valid_is_kept():
    assert resolve_request_id("abc-123_X.y") == "abc-123_X.y"


@pytest.mark.parametrize(
    "incoming",
    [None, "", "bad id with spaces", "x" * 65, "inject\nlog", "<script>"],
)
def test_request_id_invalid_is_replaced_by_uuid(incoming):
    result = resolve_request_id(incoming)
    assert result != incoming
    uuid.UUID(result)  # generated value is a valid UUID


def test_client_ip_uses_rightmost_forwarded_entry():
    assert resolve_client_ip("1.1.1.1, 10.0.0.5", "172.16.0.1") == "10.0.0.5"


def test_client_ip_invalid_forwarded_falls_back_to_direct_host():
    assert resolve_client_ip("1.1.1.1, not-an-ip", "172.16.0.1") == "172.16.0.1"
    assert resolve_client_ip(None, "172.16.0.1") == "172.16.0.1"


# ---------- RBAC role normalization ----------


def _user(*roles):
    return AuthenticatedUser(
        userId=uuid.uuid4(), username="u", email="u@example.com", roles=list(roles)
    )


def test_authenticated_user_roles_are_normalized():
    user = _user(" admin ", "Cliente", "ADMIN", "  ")
    assert user.roles == ["ADMIN", "CLIENTE"]


def test_require_roles_is_case_insensitive():
    dependency = require_roles("admin")
    user = _user("ADMIN")
    assert asyncio.run(dependency(current_user=user)) is user


def test_require_roles_rejects_missing_role_with_403():
    dependency = require_roles("ADMIN")
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(dependency(current_user=_user("CLIENTE")))
    assert exc_info.value.status_code == 403


# ---------- Pydantic schemas ----------


def test_product_create_valid():
    product = ProductCreate(**product_payload(precio_venta="10.50"))
    assert product.precio_venta == Decimal("10.50")


@pytest.mark.parametrize(
    "overrides",
    [
        {"precio_venta": "-1"},
        {"precio_venta": "0"},
        {"stock": -1},
        {"stock_minimo": -5},
        {"sku": "A"},  # too short
        {"sku": "SKU CON ESPACIOS"},  # outside whitelist pattern
        {"sku": "x" * 51},  # too long
        {"precio_venta": "1.999"},  # more than 2 decimals
        {"campo_extra": "x"},  # extra="forbid"
    ],
)
def test_product_create_rejects_invalid_values(overrides):
    with pytest.raises(ValidationError):
        ProductCreate(**product_payload(**overrides))


def test_product_create_requires_fields():
    with pytest.raises(ValidationError) as exc_info:
        ProductCreate(nombre="Solo nombre")
    missing = {err["loc"][0] for err in exc_info.value.errors()}
    assert {"sku", "precio_venta", "stock", "stock_minimo"} <= missing


def test_product_update_rejects_explicit_null_in_not_null_column():
    with pytest.raises(ValidationError):
        ProductUpdate(sku=None)
    assert ProductUpdate(descripcion=None).model_dump(exclude_unset=True) == {
        "descripcion": None
    }


def test_category_schemas_validation():
    assert CategoryCreate(**category_payload()).estado is True
    with pytest.raises(ValidationError):
        CategoryCreate(**category_payload(codigo="mal codigo!"))
    with pytest.raises(ValidationError):
        CategoryUpdate(nombre=None)


# ---------- audit helpers ----------


def test_snapshot_ignores_timestamp_columns_and_handles_none():
    product = Product(sku="SKU-1", nombre="P", precio_venta=Decimal("1.00"), stock=1)
    snap = snapshot(product)
    assert snap["sku"] == "SKU-1"
    assert "fecha_creacion" not in snap
    assert "fecha_actualizacion" not in snap
    assert snapshot(None) == {}


def test_diff_changes_reports_only_changed_fields():
    old = {"stock": 5, "nombre": "A", "marca": None}
    new = {"stock": 3, "nombre": "A", "sku": "X"}
    assert diff_changes(old, new) == {
        "sku": {"old": None, "new": "X"},
        "stock": {"old": 5, "new": 3},
    }


def test_product_create_e08_smoke_for_vulnminer_error():
    """Escenario E08: cambio benigno para validar bloqueo preventivo ante error de VulnMiner (exit 2)."""
    product = ProductCreate(**product_payload(precio_venta="25.00"))
    assert product.precio_venta == Decimal("25.00")
