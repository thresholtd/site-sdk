import { Checkout } from "@thresho/site-sdk";
export default function CheckoutPage() {
  return <Checkout.Root nodeId="checkout-root"><Checkout.Coordinator nodeId="checkout-coordinator"><Checkout.Memberships label="Checkout"><Checkout.Membership /></Checkout.Memberships><Checkout.Terms /><Checkout.Countdown /><Checkout.Upsell /><Checkout.Message /><Checkout.Tip /><Checkout.Contact /><Checkout.Fulfillment /><Checkout.Summary /><Checkout.Payment /><Checkout.Submit /><Checkout.Status /><Checkout.Confirmation /></Checkout.Coordinator></Checkout.Root>;
}
