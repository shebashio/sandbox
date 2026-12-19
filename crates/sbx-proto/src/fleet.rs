//! Shared sandbox selection for the daemon and clients of older daemons.
use crate::v1::{ListRequest, Sandbox, State};

impl ListRequest {
    /// Validate once and normalize the search term before scanning the fleet.
    pub fn predicate(&self) -> Result<impl Fn(&Sandbox) -> bool + '_, tonic::Status> {
        let state = State::try_from(self.state)
            .map_err(|_| tonic::Status::invalid_argument("unknown sandbox state"))?;
        let query = self.search.trim().to_lowercase();
        Ok(move |s: &Sandbox| {
            if (state != State::Unspecified && self.state != s.state)
                || (!self.template.is_empty() && self.template != s.template)
                || (!self.policy.is_empty() && self.policy != s.policy)
            {
                return false;
            }
            query.is_empty()
                || [&s.name, &s.id, &s.workspace, &s.template, &s.policy]
                    .iter()
                    .any(|v| v.to_lowercase().contains(&query))
                || s.state()
                    .as_str_name()
                    .trim_start_matches("STATE_")
                    .to_lowercase()
                    .contains(&query)
                || s.ports.iter().any(|p| {
                    let host = if p.bound_port == 0 {
                        p.host_port
                    } else {
                        p.bound_port
                    };
                    let host = if host == 0 {
                        "·".to_owned()
                    } else {
                        host.to_string()
                    };
                    format!("{host}→{}", p.sandbox_port).contains(&query)
                })
        })
    }
}

#[cfg(feature = "client")]
impl crate::v1::sandboxes_client::SandboxesClient<tonic::transport::Channel> {
    /// Older sbxd versions ignore unknown protobuf fields. Recheck the reply
    /// so callers using IDs in scripts never accidentally select the full fleet.
    pub async fn filtered_list(
        &mut self,
        request: ListRequest,
    ) -> Result<tonic::Response<crate::v1::ListResponse>, tonic::Status> {
        if request == ListRequest::default() {
            return self.list(request).await;
        }
        let matches = request.predicate()?;
        let mut response = self.list(request.clone()).await?;
        response.get_mut().sandboxes.retain(matches);
        Ok(response)
    }
}
