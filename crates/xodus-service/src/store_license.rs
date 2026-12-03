//! Runtime bridge wrapper; shared receipt and collection policy lives in xodus.
pub async fn handle(
    context: &crate::simple_context::SimpleContext,
    body: &[u8],
) -> xodus::models::xgameruntime::xuser::StoreLicenseTokenResponse {
    xodus::store_license::handle(
        &xodus::store_license::ReceiptContext {
            client: &context.client,
            device_token: context.device_token.clone(),
            tokens: context.tokens(),
        },
        body,
    )
    .await
}
