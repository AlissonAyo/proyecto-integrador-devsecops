"""API tests: HTTP status codes and response shapes via TestClient."""

import uuid

import pytest

from app.api.deps import get_db
from app.main import app

from tests.conftest import API
from tests.factories import category_payload, product_payload

pytestmark = pytest.mark.api

PRODUCT_FIELDS = {
    "id",
    "sku",
    "nombre",
    "descripcion",
    "marca",
    "precio_venta",
    "stock",
    "stock_minimo",
    "estado",
    "fecha_creacion",
    "fecha_actualizacion",
    "fecha_eliminacion",
}


def test_health_returns_ok(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "product-service"}
    assert "X-Request-Id" in response.headers


def test_request_id_header_is_echoed_when_safe(client):
    response = client.get("/health", headers={"X-Request-Id": "trace-123"})
    assert response.headers["X-Request-Id"] == "trace-123"


@pytest.mark.integration
def test_create_and_get_product_shape(admin_client):
    payload = product_payload(precio_venta="25.50")
    created = admin_client.post(f"{API}/products/", json=payload)
    assert created.status_code == 201
    body = created.json()
    assert set(body) == PRODUCT_FIELDS
    assert body["sku"] == payload["sku"]
    uuid.UUID(body["id"])

    fetched = admin_client.get(f"{API}/products/{body['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == body["id"]


@pytest.mark.integration
def test_list_products_returns_list(admin_client):
    admin_client.post(f"{API}/products/", json=product_payload())
    response = admin_client.get(f"{API}/products/", params={"limit": 100})
    assert response.status_code == 200
    assert isinstance(response.json(), list)
    assert len(response.json()) == 1


@pytest.mark.integration
def test_create_and_list_categories(admin_client):
    created = admin_client.post(f"{API}/categories/", json=category_payload())
    assert created.status_code == 201
    listed = admin_client.get(f"{API}/categories/")
    assert listed.status_code == 200
    assert [c["id"] for c in listed.json()] == [created.json()["id"]]


@pytest.mark.integration
@pytest.mark.parametrize("resource", ["products", "categories"])
def test_unknown_id_returns_404(admin_client, resource):
    response = admin_client.get(f"{API}/{resource}/{uuid.uuid4()}")
    assert response.status_code == 404


@pytest.mark.parametrize("resource", ["products", "categories"])
def test_invalid_uuid_returns_422(admin_client, resource):
    response = admin_client.get(f"{API}/{resource}/not-a-uuid")
    assert response.status_code == 422


def test_invalid_payload_returns_422(admin_client):
    response = admin_client.post(
        f"{API}/products/", json=product_payload(precio_venta="-5")
    )
    assert response.status_code == 422


def test_unhandled_error_returns_generic_message(admin_client):
    def _broken_db():
        raise RuntimeError("SECRET-INTERNAL-DETAIL connection string")
        yield  # pragma: no cover

    app.dependency_overrides[get_db] = _broken_db
    response = admin_client.get(f"{API}/products/")
    assert response.status_code == 500
    assert response.json() == {"detail": "Error interno del servidor"}
    assert "SECRET-INTERNAL-DETAIL" not in response.text
    assert "Traceback" not in response.text
    assert "X-Request-Id" in response.headers
