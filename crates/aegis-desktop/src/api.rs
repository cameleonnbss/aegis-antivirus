//! Client HTTP de l'API locale d'Aegis.

use serde_json::Value;

const CLIENT_HEADER: &str = "x-aegis-client";
const CLIENT_TOKEN: &str = "aegis-ui";
/// Jeton d'exécution délivré par le service (`aegis-shield`).
const TOKEN_HEADER: &str = "x-aegis-token";
const TOKEN_ENV: &str = "AEGIS_API_TOKEN";
const DATA_ENV: &str = "AEGIS_DATA_DIR";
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
        let request = self.agent.get(&format!("{}{}", self.base, path));
        let response = self.authorize(request).call();
        decode(response)
    }

    /// Envoie une commande JSON.
    pub fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        let request = self.agent.post(&format!("{}{}", self.base, path));
        let response = self.authorize(request).send_json(body.clone());
        decode(response)
    }
}

impl Client {
    /// Ajoute l'identité de l'interface et, si le service en a délivré un, le
    /// jeton de cette exécution.
    ///
    /// Le jeton est relu à chaque requête : il change à chaque démarrage du
    /// service, et un jeton périmé en cache provoquerait des 401 inexplicables
    /// après un redémarrage.
    fn authorize(&self, request: ureq::Request) -> ureq::Request {
        let request = request.set(CLIENT_HEADER, CLIENT_TOKEN);
        match current_token() {
            Some(token) => request.set(TOKEN_HEADER, &token),
            None => request,
        }
    }
}

/// Jeton d'exécution : variable d'environnement, puis `data/runtime/api-token`.
fn current_token() -> Option<String> {
    if let Ok(token) = std::env::var(TOKEN_ENV) {
        let token = token.trim().to_string();
        if !token.is_empty() {
            return Some(token);
        }
    }
    let mut candidates = Vec::new();
    if let Ok(dir) = std::env::var(DATA_ENV) {
        candidates.push(std::path::PathBuf::from(dir).join("runtime/api-token"));
    }
    candidates.push(std::path::PathBuf::from("data/runtime/api-token"));
    candidates.push(std::path::PathBuf::from("../data/runtime/api-token"));
    for path in candidates {
        if let Ok(text) = std::fs::read_to_string(&path) {
            let token = text.trim().to_string();
            if !token.is_empty() {
                return Some(token);
            }
        }
    }
    None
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
