use async_trait::async_trait;
use log::warn;
use md5::{Digest, Md5};

use crate::auth_passthrough::refetch_auth_hash;
use crate::errors::Error;
use crate::pool::ConnectionPool;

/// Authenticator trait for fetching password hashes.
#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn get_password_hash(
        &self,
        username: &str,
        pool: &ConnectionPool,
        force_refresh: bool,
    ) -> Result<String, Error>;
}

/// Authenticator that uses the static configuration in pgcat.toml.
pub struct StaticConfigAuthenticator;

#[async_trait]
impl Authenticator for StaticConfigAuthenticator {
    async fn get_password_hash(
        &self,
        username: &str,
        pool: &ConnectionPool,
        _force_refresh: bool,
    ) -> Result<String, Error> {
        match &pool.settings.user.password {
            Some(password) => {
                // If the password looks like an MD5 hash (md5 + 32 hex chars), assume it is one.
                if password.starts_with("md5") && password.len() == 35 {
                    return Ok(password[3..].to_string());
                }

                // Otherwise, assume it is cleartext and compute the hash.
                let mut hasher = Md5::new();
                hasher.update(password.as_bytes());
                hasher.update(username.as_bytes());
                let output = hasher.finalize();
                Ok(format!("{:x}", output))
            }
            None => Err(Error::ClientAuthImpossible(username.to_string())),
        }
    }
}

/// Authenticator that uses the SQL auth_query mechanism.
pub struct SqlAuthenticator;

#[async_trait]
impl Authenticator for SqlAuthenticator {
    async fn get_password_hash(
        &self,
        username: &str,
        pool: &ConnectionPool,
        force_refresh: bool,
    ) -> Result<String, Error> {
        // Check if auth_query is configured for this specific pool
        // This avoids cloning the global config
        if pool.settings.auth_query.is_none() {
            return Err(Error::ClientAuthImpossible(username.to_string()));
        }

        // Check cache first if not forced
        if !force_refresh {
            let cached_hash = {
                let guard = pool.auth_hash.read();
                guard.clone()
            };

            if let Some(hash) = cached_hash {
                return Ok(hash);
            }

            warn!("Query auth configured but no hash password found for pool. Will try to refetch it.");
        }

        // Refetch
        match refetch_auth_hash(pool).await {
            Ok(fetched_hash) => {
                // Update cache
                let mut pool_auth_hash = pool.auth_hash.write();
                *pool_auth_hash = Some(fetched_hash.clone());
                Ok(fetched_hash)
            }
            Err(err) => Err(err),
        }
    }
}

/// Chain authenticator that tries multiple authenticators in order.
pub struct ChainAuthenticator {
    authenticators: Vec<Box<dyn Authenticator>>,
}

impl ChainAuthenticator {
    pub fn new(authenticators: Vec<Box<dyn Authenticator>>) -> Self {
        Self { authenticators }
    }
}

#[async_trait]
impl Authenticator for ChainAuthenticator {
    async fn get_password_hash(
        &self,
        username: &str,
        pool: &ConnectionPool,
        force_refresh: bool,
    ) -> Result<String, Error> {
        for auth in &self.authenticators {
            match auth.get_password_hash(username, pool, force_refresh).await {
                Ok(hash) => return Ok(hash),
                Err(_) => continue, // Try next one
            }
        }
        Err(Error::ClientAuthImpossible(username.to_string()))
    }
}
