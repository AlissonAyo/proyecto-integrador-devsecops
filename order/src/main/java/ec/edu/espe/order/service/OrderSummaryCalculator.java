package ec.edu.espe.order.service;

import ec.edu.espe.order.entity.OrderItem;

import java.util.List;
import java.util.Objects;

/**
 * Resumen de una orden a partir de sus ítems ya validados: unidades totales y productos distintos.
 */
public final class OrderSummaryCalculator {

    private OrderSummaryCalculator() {
    }

    public static int totalUnits(List<OrderItem> items) {
        if (items == null) {
            return 0;
        }
        return items.stream()
                .filter(Objects::nonNull)
                .map(OrderItem::getQuantity)
                .filter(Objects::nonNull)
                .mapToInt(Integer::intValue)
                .sum();
    }

    public static long distinctProducts(List<OrderItem> items) {
        if (items == null) {
            return 0;
        }
        return items.stream()
                .filter(Objects::nonNull)
                .map(OrderItem::getProductId)
                .filter(Objects::nonNull)
                .distinct()
                .count();
    }
}
