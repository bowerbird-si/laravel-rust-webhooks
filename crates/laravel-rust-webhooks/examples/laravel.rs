//! Configure a Laravel receiver with its own symmetric signing key.

use laravel::Application;
use laravel::http::{Request, StatusCode};
use laravel_rust_webhooks::{StandardWebhookVerifier, VerifiedWebhookId, VerifyWebhook};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let secret = std::env::var("ORDERS_WEBHOOK_SECRET")?;
    let verifier = StandardWebhookVerifier::from_serialized_secret(&secret)?;
    let _application = Application::configure()
        .with_routing(move |routing, _| {
            routing.routes(move |router| {
                router
                    .post("/webhooks/orders", receive_order)
                    .middleware(VerifyWebhook::new(verifier));
            });
        })
        .try_create()?;
    Ok(())
}

async fn receive_order(request: Request) -> StatusCode {
    if let Some(id) = request.extension::<VerifiedWebhookId>() {
        // Use id.as_str() as the key in your application's idempotency store.
        println!("Verified order delivery {}", id.as_str());
        StatusCode::NO_CONTENT
    } else {
        StatusCode::UNAUTHORIZED
    }
}
