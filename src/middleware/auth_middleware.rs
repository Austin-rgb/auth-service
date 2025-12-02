use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::error::ErrorUnauthorized;
use actix_web::http::header;
use actix_web::{Error, HttpResponse};
use futures_util::future::{ready, LocalBoxFuture, Ready};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use crate::auth::{self, Claims};

pub struct Auth;

impl<S, B> Transform<S, ServiceRequest> for Auth
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = AuthMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(AuthMiddleware {
            service: Rc::new(service),
        }))
    }
}

pub struct AuthMiddleware<S> {
    service: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for AuthMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    actix_web::dev::forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let auth_header = req.headers().get(header::AUTHORIZATION);
        
        match auth_header {
            Some(header_value) => {
                let header_str = header_value.to_str().unwrap_or("");
                
                if header_str.starts_with("Bearer ") {
                    let token = &header_str[7..];
                    
                    match auth::validate_jwt(token) {
                        Ok(claims) => {
                            // Inject claims into request extensions
                            req.extensions_mut().insert(claims);
                            let svc = Rc::clone(&self.service);
                            Box::pin(svc.call(req))
                        }
                        Err(e) => {
                            println!("JWT validation error: {:?}", e);
                            Box::pin(ready(Err(ErrorUnauthorized("Invalid or expired token"))))
                        }
                    }
                } else {
                    Box::pin(ready(Err(ErrorUnauthorized("Invalid authorization header format"))))
                }
            }
            None => {
                Box::pin(ready(Err(ErrorUnauthorized("Missing authorization header"))))
            }
        }
    }
}
