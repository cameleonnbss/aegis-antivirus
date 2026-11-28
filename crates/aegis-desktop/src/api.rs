//! Client HTTP de l'API locale d'Aegis.

use serde_json::Value;

const CLIENT_HEADER: &str = "x-aegis-client";
const CLIENT_TOKEN: &str = "aegis-ui";
const CONNECT_TIMEOUT_SECS: u64 = 2;
const REQUEST_TIMEOUT_SECS: u64 = 120;

/// Client bloquant, utilisé depuis le fil d'arrière-plan de l'interface.
pub struct Client {
    base: String,
    agent: ureq::Agent,
}

impl Client {
    /// Client visant `http://127.0.0.1:<port>`.
    pub fn new(port: u16) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS))
            .timeout(std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS))
            .build();
        Self {
            base: format!("http://127.0.0.1:{port}"),
            agent,
        }
    }

    /// Lit une ressource JSON.
    pub fn get(&self, path: &str) -> Result<Value, String> {
        let response = self
            .agent
            .get(&format!("{}{}", self.base, path))
            .set(CLIENT_HEADER, CLIENT_TOKEN)
            .call();
        decode(response)
    }

    /// Envoie une commande JSON.
    pub fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        let response = self
            .agent
            .post(&format!("{}{}", self.base, path))
            .set(CLIENT_HEADER, CLIENT_TOKEN)
            .send_json(body.clone());
        decode(response)
    }
}

fn decode(response: Result<ureq::Response, ureq::Error>) -> Result<Value, String> {
    match response {
        Ok(response) => response
            .into_json::<Value>()
            .map_err(|error| format!("réponse illisible : {error}")),
        Err(ureq::Error::Status(code, response)) => {
            let detail = response
                .into_string()
                .unwrap_or_else(|_| "corps indisponible".to_string());
            Err(format!("HTTP {code} : {detail}"))
        }
        Err(ureq::Error::Transport(transport)) => Err(format!("service injoignable : {transport}")),
    }
}
