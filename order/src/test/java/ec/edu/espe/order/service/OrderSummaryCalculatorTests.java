package ec.edu.espe.order.service;

import ec.edu.espe.order.entity.OrderItem;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class OrderSummaryCalculatorTests {

    private static OrderItem item(UUID productId, Integer quantity) {
        OrderItem item = new OrderItem();
        item.setProductId(productId);
        item.setQuantity(quantity);
        return item;
    }

    @Test
    void sumaLasUnidadesDeTodosLosItems() {
        List<OrderItem> items = List.of(item(UUID.randomUUID(), 2), item(UUID.randomUUID(), 3));

        assertThat(OrderSummaryCalculator.totalUnits(items)).isEqualTo(5);
    }

    @Test
    void cuentaProductosDistintos() {
        UUID repetido = UUID.randomUUID();
        List<OrderItem> items = List.of(item(repetido, 1), item(repetido, 4), item(UUID.randomUUID(), 1));

        assertThat(OrderSummaryCalculator.distinctProducts(items)).isEqualTo(2);
    }

    @Test
    void ignoraListasNulasEItemsIncompletos() {
        List<OrderItem> items = Arrays.asList(null, item(null, null), item(UUID.randomUUID(), 2));

        assertThat(OrderSummaryCalculator.totalUnits(null)).isZero();
        assertThat(OrderSummaryCalculator.distinctProducts(null)).isZero();
        assertThat(OrderSummaryCalculator.totalUnits(items)).isEqualTo(2);
        assertThat(OrderSummaryCalculator.distinctProducts(items)).isEqualTo(1);
    }
}
