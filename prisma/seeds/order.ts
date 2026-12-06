import { generateInvoice } from "../../lib/invoice";
import type {
  Address,
  Order,
  OrderItem,
  PrismaClient,
  Product,
  User,
} from "../../lib/generated/prisma/client";

type OrderItemSeed = Pick<OrderItem, "quantity"> & { productIndex: number };
type OrderSeed = Pick<Order, "id" | "status"> & { items: OrderItemSeed[] };

interface OrderSeedContext {
  products: Pick<Product, "id" | "name" | "price">[];
  bob: Pick<User, "id" | "email">;
  bobAddress: Address;
}

const orders = [
  {
    id: "ORD-001",
    status: "DELIVERED",
    items: [
      { productIndex: 0, quantity: 2 },
      { productIndex: 1, quantity: 2 },
      { productIndex: 5, quantity: 1 },
    ],
  },
  {
    id: "ORD-002",
    status: "SHIPPED",
    items: [
      { productIndex: 2, quantity: 2 },
      { productIndex: 16, quantity: 2 },
    ],
  },
  {
    id: "ORD-003",
    status: "PROCESSING",
    items: [
      { productIndex: 3, quantity: 2 },
      { productIndex: 14, quantity: 1 },
    ],
  },
] satisfies OrderSeed[];

export async function seedOrders(
  prisma: PrismaClient,
  { products: allProducts, bob, bobAddress }: OrderSeedContext
) {
  const bobOrderIds = orders.map((order) => order.id);

  await prisma.orderItem.deleteMany({
    where: {
      orderId: {
        in: bobOrderIds,
      },
    },
  });

  await prisma.order.deleteMany({
    where: {
      id: {
        in: bobOrderIds,
      },
    },
  });

  for (const { id: orderId, status, items } of orders) {
    const orderTotal = items.reduce((sum, item) => {
      const product = allProducts[item.productIndex];
      return sum + product.price * item.quantity;
    }, 0);

    const order = await prisma.order.create({
      data: {
        id: orderId,
        userId: bob.id,
        addressId: bobAddress.id,
        total: Math.round(orderTotal * 100) / 100,
        status,
      },
    });

    const orderItems = [];
    for (const item of items) {
      const product = allProducts[item.productIndex];
      const orderItem = await prisma.orderItem.create({
        data: {
          orderId: order.id,
          productId: product.id,
          quantity: item.quantity,
          priceAtPurchase: product.price,
        },
      });
      orderItems.push({ ...orderItem, product });
    }

    await generateInvoice({
      orderId: order.id,
      createdAt: order.createdAt,
      customerName: "Bob",
      customerEmail: bob.email,
      address: {
        street: bobAddress.street,
        city: bobAddress.city,
        state: bobAddress.state,
        zipCode: bobAddress.zipCode,
        country: bobAddress.country,
      },
      items: orderItems.map((item) => ({
        name: item.product.name,
        quantity: item.quantity,
        priceAtPurchase: item.priceAtPurchase,
      })),
      total: order.total,
    });

    console.log(`Created order ${order.id} with invoice`);
  }

  console.log(`Created ${bobOrderIds.length} orders for Bob with invoices`);
}
