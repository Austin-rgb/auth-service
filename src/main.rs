use authnz::AuthnModule;
use authz::Module as AuthzModule;
use dotenvy::dotenv;
use ferrumec::{LocalInfra, modules};
use ferrumec_main::launch;
use notification::NotificationModule;
use groups::GroupsModule;
use semilive::KlassModule;

#[tokio::main]
async fn main() {
    dotenv().ok();
    let infra = LocalInfra::new().await.expect("coould not connect infra");
    let modls = modules![infra.clone();("/auth",AuthnModule),("/permissions",AuthzModule),("/groups",GroupsModule),("/notifications",NotificationModule),("/semilive",KlassModule),].expect("could not bundle modules");
    if let Err(e)=launch(modls, infra).await{
        tracing::error!("could not launch service: {e}")
    };
}
