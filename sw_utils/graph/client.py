import logging

from eth_typing import BlockNumber
from gql import Client, GraphQLRequest, gql
from gql.client import AsyncClientSession
from gql.transport.aiohttp import AIOHTTPTransport
from graphql import DocumentNode
from tenacity import RetryCallState

from sw_utils.graph.decorators import retry_gql_errors

logger = logging.getLogger(__name__)


class GraphClient:
    def __init__(
        self,
        endpoint: str,
        request_timeout: int = 10,
        retry_timeout: int = 60,
        page_size: int = 100,
    ) -> None:
        self.endpoint = endpoint
        self.request_timeout = request_timeout
        self.retry_timeout = retry_timeout
        self.page_size = page_size
        transport = AIOHTTPTransport(url=endpoint, timeout=self.request_timeout)
        self.gql_client = Client(transport=transport, execute_timeout=self.request_timeout)
        self.session: AsyncClientSession | None = None

    async def setup(self) -> None:
        self.session = await self.gql_client.connect_async(reconnecting=False)

    async def disconnect(self) -> None:
        if self.session is None:
            return
        await self.gql_client.close_async()
        self.session = None

    async def run_query(
        self, query: GraphQLRequest | DocumentNode, params: dict | None = None
    ) -> dict:
        if not self.session:
            raise RuntimeError("GraphClient session is not initialized. Call 'setup' first.")

        variables: dict | None
        if isinstance(query, GraphQLRequest):
            variables = {**(query.variable_values or {}), **(params or {})}
        else:
            variables = params
        request = GraphQLRequest(query, variable_values=variables or None)

        def log_before(retry_state: 'RetryCallState') -> None:
            if retry_state.attempt_number <= 1:
                return
            msg = 'Retrying %s graph query, attempt %s'
            query_name = 'Unknown'
            definitions = request.document.definitions
            if definitions and hasattr(definitions[0], 'name') and definitions[0].name:
                query_name = definitions[0].name.value
            args = (query_name, retry_state.attempt_number)
            logger.log(logging.INFO, msg, *args)

        retry_decorator = retry_gql_errors(delay=self.retry_timeout, before=log_before)
        result = await retry_decorator(self.session.execute)(request)
        return result

    async def fetch_pages(
        self,
        query: GraphQLRequest | DocumentNode,
        params: dict | None = None,
        page_size: int | None = None,
        cursor_pagination: bool = False,
    ) -> list[dict]:
        """
        Fetches all pages of the query. Returns concatenated result.
        Supports both offset-based and cursor-based pagination.
        """
        if page_size is None:
            page_size = self.page_size

        params = params.copy() if params else {}

        skip = 0
        cursor = ''
        all_items = []
        while True:
            if cursor_pagination:
                params.update({'first': page_size, 'lastID': cursor})
            else:
                params.update({'first': page_size, 'skip': skip})
            res = await self.run_query(query, params)
            entity = list(res.keys())[0]
            items = res[entity]
            all_items.extend(items)

            if len(items) < page_size:
                break

            if cursor_pagination:
                cursor = items[-1]['id']
            else:
                skip += page_size

        return all_items

    async def get_last_synced_block(self) -> BlockNumber:
        query = gql(
            """
            query getBlock {
              _meta {
                block {
                  number
                }
              }
            }
        """
        )

        res = await self.run_query(query)
        return BlockNumber(res['_meta']['block']['number'])
