// Attribution: translated from nonagenticai/contract_scanner_service
// tests/unit/fixtures/sveltekit/gql_docs.ts — gql-tagged template literals exported as
// module-level consts.

import { gql } from 'graphql-request';

export const CREATE_CLIENT = gql`
  mutation CreateClient($input: CoreClientCreate_Input!) {
    Corecore_createClient(input: $input) {
      id
      name
      email
    }
  }
`;

export const LIST_CLIENTS = gql`
  query ListClients {
    Corecore_clients {
      id
      name
    }
  }
`;

// Sanity — `graphql` tag is also valid in some codebases.
export const DELETE_CLIENT = graphql`
  mutation DeleteClient($clientId: CoreUUID!) {
    Corecore_deleteClient(client_id: $clientId) {
      id
    }
  }
`;

// Regular code that must not be picked up by the parser.
export const SOME_CONSTANT = 42;

export function buildUrl(id: string): string {
  return `/api/clients/${id}`;
}
