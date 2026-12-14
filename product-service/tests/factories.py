"""Payload builders for tests."""

import uuid


def product_payload(**overrides):
    data = {
        "sku": f"SKU-{uuid.uuid4().hex[:8]}",
        "nombre": "Producto de prueba",
        "descripcion": "desc",
        "marca": "Marca",
        "precio_venta": "19.99",
        "stock": 10,
        "stock_minimo": 2,
        "estado": True,
    }
    data.update(overrides)
    return data


def category_payload(**overrides):
    data = {
        "codigo": f"CAT-{uuid.uuid4().hex[:8]}",
        "nombre": "Categoria de prueba",
        "descripcion": "desc",
        "estado": True,
    }
    data.update(overrides)
    return data
