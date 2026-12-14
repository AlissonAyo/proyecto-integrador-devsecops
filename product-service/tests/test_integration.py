"""Integration tests: CRUD functions and endpoints on in-memory SQLite.

Not covered here: POST /internal/products/stock/reserve and /stock/release,
because app/crud/stock.py uses PostgreSQL-only pg_advisory_xact_lock.
"""

import pytest
from sqlalchemy.exc import IntegrityError

from app.crud.category import (
    create_category,
    delete_category,
    get_categories,
    get_category,
    update_category,
)
from app.crud.product import (
    create_product,
    delete_product,
    get_product,
    get_product_references,
    get_products,
    update_product,
)
from app.schemas.category import CategoryCreate, CategoryUpdate
from app.schemas.product import ProductCreate, ProductUpdate

from tests.conftest import API
from tests.factories import category_payload, product_payload

pytestmark = pytest.mark.integration


def test_product_crud_lifecycle(db_session):
    created = create_product(db_session, ProductCreate(**product_payload(sku="SKU-1")))
    assert created.id is not None
    assert created.fecha_creacion is not None

    assert get_product(db_session, created.id).sku == "SKU-1"

    updated = update_product(db_session, created, ProductUpdate(stock=99))
    assert updated.stock == 99

    deleted = delete_product(db_session, updated)
    assert deleted.estado is False
    assert deleted.fecha_eliminacion is not None
    # Soft-deleted rows are hidden from get/list
    assert get_product(db_session, created.id) is None
    assert get_products(db_session) == []


def test_product_list_pagination_and_order(db_session):
    for name in ["Cc", "Aa", "Bb"]:
        create_product(db_session, ProductCreate(**product_payload(nombre=name)))
    first_page = get_products(db_session, skip=0, limit=2)
    assert [p.nombre for p in first_page] == ["Aa", "Bb"]
    assert [p.nombre for p in get_products(db_session, skip=2, limit=2)] == ["Cc"]


def test_product_references_include_soft_deleted(db_session):
    keep = create_product(db_session, ProductCreate(**product_payload()))
    gone = create_product(db_session, ProductCreate(**product_payload()))
    delete_product(db_session, gone)
    items, total = get_product_references(db_session)
    assert total == 2
    estados = {item["id"]: item["estado"] for item in items}
    assert estados == {keep.id: True, gone.id: False}


def test_duplicate_sku_raises_integrity_error(db_session):
    create_product(db_session, ProductCreate(**product_payload(sku="DUP-1")))
    with pytest.raises(IntegrityError):
        create_product(db_session, ProductCreate(**product_payload(sku="DUP-1")))
    db_session.rollback()


def test_category_crud_lifecycle(db_session):
    created = create_category(
        db_session, CategoryCreate(**category_payload(codigo="C-1"))
    )
    assert get_category(db_session, created.id).codigo == "C-1"
    update_category(db_session, created, CategoryUpdate(nombre="Nuevo nombre"))
    assert get_category(db_session, created.id).nombre == "Nuevo nombre"
    assert len(get_categories(db_session)) == 1
    delete_category(db_session, created)
    assert get_category(db_session, created.id) is None


@pytest.mark.api
def test_create_product_with_duplicate_sku_returns_409(admin_client):
    payload = product_payload(sku="SKU-DUP")
    assert admin_client.post(f"{API}/products/", json=payload).status_code == 201
    response = admin_client.post(f"{API}/products/", json=payload)
    assert response.status_code == 409
    assert response.json() == {"detail": "Ya existe un producto con ese SKU"}


@pytest.mark.api
def test_create_category_with_duplicate_code_returns_409(admin_client):
    payload = category_payload(codigo="CAT-DUP")
    assert admin_client.post(f"{API}/categories/", json=payload).status_code == 201
    assert admin_client.post(f"{API}/categories/", json=payload).status_code == 409


@pytest.mark.api
@pytest.mark.parametrize("resource", ["products", "categories"])
@pytest.mark.parametrize("params", [{"limit": 101}, {"limit": 0}, {"page": 0}])
def test_pagination_limits_are_enforced(admin_client, resource, params):
    response = admin_client.get(f"{API}/{resource}/", params=params)
    assert response.status_code == 422


@pytest.mark.api
def test_product_endpoint_lifecycle(admin_client):
    created = admin_client.post(f"{API}/products/", json=product_payload(stock=5))
    assert created.status_code == 201
    product_id = created.json()["id"]

    patched = admin_client.patch(f"{API}/products/{product_id}", json={"stock": 7})
    assert patched.status_code == 200
    assert patched.json()["stock"] == 7

    deleted = admin_client.delete(f"{API}/products/{product_id}")
    assert deleted.status_code == 200
    assert deleted.json()["estado"] is False
    assert deleted.json()["fecha_eliminacion"] is not None

    assert admin_client.get(f"{API}/products/{product_id}").status_code == 404
