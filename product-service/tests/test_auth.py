"""Authentication and authorization tests (Bearer, RBAC, internal API key)."""

import uuid

import pytest

from tests.conftest import API
from tests.factories import category_payload, product_payload

pytestmark = pytest.mark.auth


# ---------- Authentication (get_current_user NOT overridden) ----------


@pytest.mark.api
@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/products/"),
        ("POST", "/products/"),
        ("GET", "/categories/"),
        ("DELETE", f"/products/{uuid.UUID(int=1)}"),
    ],
)
def test_missing_token_returns_401_with_bearer_challenge(client, method, path):
    response = client.request(method, f"{API}{path}")
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.api
def test_non_bearer_scheme_returns_401(client):
    response = client.get(
        f"{API}/products/", headers={"Authorization": "Basic dXNlcjpwYXNz"}
    )
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


# ---------- Authorization (RBAC, see app/security/roles.py) ----------


@pytest.mark.api
@pytest.mark.parametrize("role", ["ADMIN", "OPERADOR", "CLIENTE", "VENDEDOR"])
def test_all_roles_can_read(login_as, role):
    c = login_as(role)
    assert c.get(f"{API}/products/").status_code == 200
    assert c.get(f"{API}/categories/").status_code == 200


@pytest.mark.api
def test_user_without_known_role_gets_403(login_as):
    c = login_as("INVITADO")
    assert c.get(f"{API}/products/").status_code == 403


@pytest.mark.api
@pytest.mark.parametrize("role", ["CLIENTE", "OPERADOR", "VENDEDOR"])
def test_non_admin_cannot_write_products(login_as, role):
    # Seed a product as ADMIN, then switch role
    product_id = (
        login_as("ADMIN").post(f"{API}/products/", json=product_payload()).json()["id"]
    )

    c = login_as(role)
    assert c.post(f"{API}/products/", json=product_payload()).status_code == 403
    assert c.patch(f"{API}/products/{product_id}", json={"stock": 1}).status_code == 403
    assert c.delete(f"{API}/products/{product_id}").status_code == 403


@pytest.mark.api
@pytest.mark.parametrize("role", ["CLIENTE", "OPERADOR"])
def test_non_admin_cannot_write_categories(login_as, role):
    category_id = (
        login_as("ADMIN")
        .post(f"{API}/categories/", json=category_payload())
        .json()["id"]
    )

    c = login_as(role)
    assert c.post(f"{API}/categories/", json=category_payload()).status_code == 403
    response = c.patch(f"{API}/categories/{category_id}", json={"nombre": "Otro"})
    assert response.status_code == 403
    assert c.delete(f"{API}/categories/{category_id}").status_code == 403


@pytest.mark.api
def test_admin_can_create_update_delete(login_as):
    c = login_as("admin")  # lower-case role is normalized
    product_id = c.post(f"{API}/products/", json=product_payload()).json()["id"]
    response = c.patch(f"{API}/products/{product_id}", json={"nombre": "Nuevo"})
    assert response.status_code == 200
    assert c.delete(f"{API}/products/{product_id}").status_code == 200


# ---------- Internal API key (app/security/internal.py) ----------


@pytest.mark.api
@pytest.mark.parametrize(
    "headers",
    [{}, {"X-Internal-Api-Key": "wrong"}, {"X-Internal-Api-Key": "w" * 48}],
    ids=["missing", "short-wrong", "long-wrong"],
)
def test_internal_endpoint_rejects_missing_or_wrong_key(client, headers):
    response = client.get(f"{API}/internal/products", headers=headers)
    assert response.status_code == 401
    assert response.json() == {"detail": "Acceso no autorizado"}


@pytest.mark.api
def test_internal_endpoint_ignores_user_identity(login_as):
    # A logged-in ADMIN without the internal key is still rejected
    c = login_as("ADMIN")
    assert c.get(f"{API}/internal/products").status_code == 401


@pytest.mark.api
@pytest.mark.integration
def test_internal_endpoints_accept_correct_key(login_as, internal_headers):
    c = login_as("ADMIN")
    product = c.post(f"{API}/products/", json=product_payload()).json()

    listed = c.get(f"{API}/internal/products", headers=internal_headers)
    assert listed.status_code == 200
    body = listed.json()
    assert body["total"] == 1
    assert body["items"][0] == {
        "id": product["id"],
        "sku": product["sku"],
        "estado": True,
    }

    detail = c.get(
        f"{API}/internal/products/{product['id']}", headers=internal_headers
    )
    assert detail.status_code == 200
    assert set(detail.json()) == {
        "id",
        "sku",
        "nombre",
        "precio_venta",
        "stock",
        "estado",
    }
