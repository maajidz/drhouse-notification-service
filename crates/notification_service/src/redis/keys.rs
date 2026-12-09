/*  Copyright 2022-23, Juspay India Pvt Ltd
    This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License
    as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. This program
    is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more details. You should have received a copy of
    the GNU Affero General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.
*/

use crate::common::types::TokenOrigin;

pub fn notification_client_key(client_id: &str, shard: &u64) -> String {
    // let (client_split, _) = client_id.split_at(13);
    format!("N{}{{{shard}}}", client_id)
}

pub fn client_details_key(token_origin: TokenOrigin, token: &str) -> String {
    // Hash before the key is built so Redis monitors and slowlogs never store the JWT.
    let token_hash = sha256::digest(token.as_bytes());
    match token_origin {
        TokenOrigin::DriverApp => format!("NS:{token_hash}"),
        _ => format!("NS:{}:{token_hash}", token_origin.as_str()),
    }
}

pub fn pubsub_channel_key() -> &'static str {
    "active-notification"
}

pub fn client_connect_channel_key(instance_id: &str) -> String {
    format!("client-connect:{instance_id}")
}

pub fn client_owner_key(client_id: &str) -> String {
    format!("NSO:{client_id}")
}

pub fn notification_event_key(event_id: &str) -> String {
    format!("NSE:{event_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_key_stores_a_hash_of_the_token() {
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkb2MifQ.signature";
        let hash = sha256::digest(token.as_bytes());
        let doctor = client_details_key(TokenOrigin::DriverApp, token);
        let rider = client_details_key(TokenOrigin::RiderApp, token);
        assert_eq!(doctor, format!("NS:{hash}"));
        assert_eq!(rider, format!("NS:RiderApp:{hash}"));
        assert!(!doctor.contains(token));
        assert!(!rider.contains(token));
        assert_eq!(doctor, client_details_key(TokenOrigin::DriverApp, token));
    }
}
