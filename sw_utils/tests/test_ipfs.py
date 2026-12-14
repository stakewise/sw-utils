import json
from functools import partial
from pathlib import Path
from typing import Any, AsyncIterator
from unittest import mock

import aiohttp
import pytest
from aiohttp import ClientResponseError, ClientSession, RequestInfo
from multidict import CIMultiDict, CIMultiDictProxy
from multiformats import CID
from yarl import URL

from sw_utils.exceptions import IpfsException
from sw_utils.ipfs import (
    BaseUploadClient,
    FilebaseUploadClient,
    IpfsFetchClient,
    IpfsMultiUploadClient,
    IpfsUploadClient,
    PinataUploadClient,
    _dump_json,
    _verify_uploaded_cid,
)
from sw_utils.ipfs_unixfs import _encode_varint, compute_cid

FIXTURES_DIR = Path(__file__).parent / 'fixtures'

# Real CIDv1 (sha2-256) that `ipfs add --cid-version 1` (and Pinata/Filebase, same defaults)
# produce for b'abc'.
ABC_CID = 'bafkreif2pall7dybz7vecqka3zo24irdwabwdi4wc55jznaq75q7eaavvu'
# A valid but unrelated CID (real CID of b'xyz'), used to simulate a provider returning a
# well-formed CID that does not commit to the uploaded content.
WRONG_CID = 'bafkreibwbc6kdzcou3cne2hlnwyceybgtcjmbnblq257dz32n6qwypesqi'

# Fetched once from https://stakewise.myfilebase.com/ipfs/{cid}?format=car and committed
# as-is; both are real, small mainnet objects.
SMALL_CID = 'QmawUdo17Fvo7xa6ARCUSMV1eoVwPtVuzx8L8Crj2xozWm'
SMALL_CAR = (FIXTURES_DIR / f'{SMALL_CID}.car').read_bytes()
SMALL_CONTENT = b'[{"a":"b"}]'

CONFIG_CID = 'QmeCywDfupWC7jz5EDHsU5yEb2unAhn8iSGWBUEdrMjdMc'
CONFIG_CAR = (FIXTURES_DIR / f'{CONFIG_CID}.car').read_bytes()

# Real raw-codec CID; the fixture is what Filebase gateways answered for `?format=car`:
# a valid CARv1 header followed by a plain-text gateway error instead of the block.
GATEWAY_ERROR_CID = 'bafkreibibpxrwdfarrwshoupthutcvxp6dvxupkmn4hbgvjm3m5rka2or4'
GATEWAY_ERROR_CAR = (FIXTURES_DIR / f'{GATEWAY_ERROR_CID}.gateway-error.car').read_bytes()
GATEWAY_ERROR_MESSAGE = 'CAR stream truncated, response is incomplete'

RAW_CONTENT = b'abc'
RAW_CONTENT_TYPE = 'application/vnd.ipld.raw'
CAR_CONTENT_TYPE = 'application/vnd.ipld.car'
DAG_PB_CID_V1 = str(CID.decode(SMALL_CID).set(version=1))

ENDPOINT = 'https://one'


def _tampered(car: bytes) -> bytes:
    tampered = bytearray(car)
    tampered[-1] ^= 0xFF
    return bytes(tampered)


def _tampered_mid(car: bytes) -> bytes:
    tampered = bytearray(car)
    tampered[len(tampered) // 2] ^= 0xFF
    return bytes(tampered)


def _truncated(car: bytes, drop: int) -> bytes:
    return car[:-drop]


class _FakeContent:
    def __init__(self, body: bytes) -> None:
        self._body = body

    async def iter_chunked(self, chunk_size: int) -> AsyncIterator[bytes]:
        for offset in range(0, len(self._body), chunk_size):
            yield self._body[offset : offset + chunk_size]


class _FakeGetResponse:
    def __init__(
        self,
        body: bytes,
        status: int = 200,
        content_type: str = CAR_CONTENT_TYPE,
        content_length: int | None = -1,
    ) -> None:
        self._body = body
        self.status = status
        self.headers = {'Content-Type': content_type}
        # -1 derives Content-Length from the body; None simulates a missing header.
        self.content_length = len(body) if content_length == -1 else content_length
        self.content = _FakeContent(body)

    async def __aenter__(self) -> '_FakeGetResponse':
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        return None

    def raise_for_status(self) -> None:
        if self.status >= 400:
            raise ValueError(f'unexpected status {self.status}')

    async def read(self) -> bytes:
        return self._body


_raw_response = partial(_FakeGetResponse, content_type=RAW_CONTENT_TYPE)


def _single_block_car(cid: CID, block: bytes) -> bytes:
    # decode_car ignores the header (roots are untrusted), so a placeholder byte stands in for it.
    parts = [b'\x00', bytes(cid) + block]
    return b''.join(_encode_varint(len(part)) + part for part in parts)


class TestDecodeCar:
    async def test_valid_car_returns_content(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[])
        data = await client._decode_car(CID.decode(SMALL_CID), SMALL_CAR)
        assert data == SMALL_CONTENT

    async def test_valid_multi_block_car_returns_content(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[])
        data = await client._decode_car(CID.decode(CONFIG_CID), CONFIG_CAR)
        assert json.loads(data)['supported_relays'] is not None

    async def test_tampered_car_raises(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[])
        with pytest.raises(IpfsException, match='CAR verification failed'):
            await client._decode_car(CID.decode(SMALL_CID), _tampered(SMALL_CAR))

    async def test_mid_payload_byte_flip_raises(self) -> None:
        # A flip inside a block payload (not the CAR header) must still be caught.
        client = IpfsFetchClient(ipfs_endpoints=[])
        with pytest.raises(IpfsException, match='CAR verification failed'):
            await client._decode_car(CID.decode(CONFIG_CID), _tampered_mid(CONFIG_CAR))

    async def test_truncated_car_raises(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[])
        with pytest.raises(IpfsException, match='CAR verification failed'):
            await client._decode_car(CID.decode(CONFIG_CID), _truncated(CONFIG_CAR, 500))


class _FakeIpfsRpcClient:
    def __init__(self, *, dag_export: bytes = b'') -> None:
        self.dag = mock.Mock()
        self.dag.export = mock.Mock(return_value=dag_export)

    def __enter__(self) -> '_FakeIpfsRpcClient':
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None


class TestIpfsFetchClient:
    async def test_fetch_bytes_decodes_verified_car(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['https://one'])
        with mock.patch.object(ClientSession, 'get', side_effect=[_FakeGetResponse(SMALL_CAR)]):
            data = await client.fetch_bytes(SMALL_CID)
        assert data == SMALL_CONTENT

    async def test_fetch_bytes_falls_through_to_next_endpoint_on_tampered_car(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['https://one', 'https://two'])
        with mock.patch.object(
            ClientSession,
            'get',
            side_effect=[_FakeGetResponse(_tampered(SMALL_CAR)), _FakeGetResponse(SMALL_CAR)],
        ), mock.patch('sw_utils.ipfs.logger.warning') as warning:
            data = await client.fetch_bytes(SMALL_CID)
        assert data == SMALL_CONTENT
        warning.assert_called_once()

    async def test_fetch_bytes_raises_when_all_endpoints_have_tampered_car(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['https://one', 'https://two'], retry_timeout=0)
        tampered = _tampered(SMALL_CAR)
        with mock.patch.object(
            ClientSession,
            'get',
            side_effect=[_FakeGetResponse(tampered), _FakeGetResponse(tampered)],
        ):
            with pytest.raises(IpfsException, match='Failed to fetch IPFS data'):
                await client.fetch_bytes(SMALL_CID)

    async def test_fetch_json_parses_verified_car(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['https://one'])
        with mock.patch.object(ClientSession, 'get', side_effect=[_FakeGetResponse(CONFIG_CAR)]):
            data = await client.fetch_json(CONFIG_CID)
        assert data['supported_relays'] is not None

    async def test_fetch_bytes_raises_when_no_endpoint_serves_car(self) -> None:
        non_car = _FakeGetResponse(SMALL_CONTENT, content_type='application/json')
        client = IpfsFetchClient(ipfs_endpoints=['https://one', 'https://two'], retry_timeout=0)
        with mock.patch.object(ClientSession, 'get', side_effect=[non_car, non_car]) as get:
            with pytest.raises(IpfsException, match='Failed to fetch IPFS data'):
                await client.fetch_bytes(SMALL_CID)
        assert get.call_count == 2

    async def test_fetch_bytes_raises_when_endpoints_are_tampered_or_non_car(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['https://one', 'https://two'], retry_timeout=0)
        with mock.patch.object(
            ClientSession,
            'get',
            side_effect=[
                _FakeGetResponse(_tampered(SMALL_CAR)),
                _FakeGetResponse(SMALL_CONTENT, content_type='application/json'),
            ],
        ):
            with pytest.raises(IpfsException, match='Failed to fetch IPFS data'):
                await client.fetch_bytes(SMALL_CID)

    async def test_fetch_bytes_falls_through_non_car_endpoint_to_verified_car(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['https://one', 'https://two'])
        with mock.patch.object(
            ClientSession,
            'get',
            side_effect=[
                _FakeGetResponse(SMALL_CONTENT, content_type='application/json'),
                _FakeGetResponse(SMALL_CAR),
            ],
        ):
            data = await client.fetch_bytes(SMALL_CID)
        assert data == SMALL_CONTENT

    async def test_fetch_bytes_rejects_poisoned_gateway_when_it_is_the_only_endpoint(
        self,
    ) -> None:
        poisoned = _FakeGetResponse(b'{"oracles": []}', content_type='application/json')
        client = IpfsFetchClient(ipfs_endpoints=['https://one'], retry_timeout=0)
        with mock.patch.object(ClientSession, 'get', side_effect=[poisoned]):
            with pytest.raises(IpfsException, match='Failed to fetch IPFS data'):
                await client.fetch_bytes(SMALL_CID)

    async def test_ipfs_rpc_node_returns_verified_car(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['/dns/node/tcp/5001'])
        rpc_client = _FakeIpfsRpcClient(dag_export=SMALL_CAR)
        with mock.patch('sw_utils.ipfs.ipfshttpclient.connect', return_value=rpc_client):
            data = await client.fetch_bytes(SMALL_CID)
        assert data == SMALL_CONTENT
        rpc_client.dag.export.assert_called_once()

    async def test_ipfs_rpc_node_tampered_car_raises(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['/dns/node/tcp/5001'], retry_timeout=0)
        rpc_client = _FakeIpfsRpcClient(dag_export=_tampered(SMALL_CAR))
        with mock.patch('sw_utils.ipfs.ipfshttpclient.connect', return_value=rpc_client):
            with pytest.raises(IpfsException, match='Failed to fetch IPFS data'):
                await client.fetch_bytes(SMALL_CID)

    async def test_fetch_bytes_skips_endpoint_when_content_length_exceeds_limit(self) -> None:
        client = IpfsFetchClient(
            ipfs_endpoints=['https://one'], retry_timeout=0, max_content_size=len(SMALL_CAR) - 1
        )
        with mock.patch.object(ClientSession, 'get', side_effect=[_FakeGetResponse(SMALL_CAR)]):
            with pytest.raises(IpfsException, match='Failed to fetch IPFS data'):
                await client.fetch_bytes(SMALL_CID)

    async def test_fetch_bytes_skips_endpoint_when_body_exceeds_limit_without_content_length(
        self,
    ) -> None:
        # Content-Length may be absent or wrong, so the body itself is capped while streaming.
        oversized = _FakeGetResponse(SMALL_CAR, content_length=None)
        client = IpfsFetchClient(
            ipfs_endpoints=['https://one'], retry_timeout=0, max_content_size=len(SMALL_CAR) - 1
        )
        with mock.patch.object(ClientSession, 'get', side_effect=[oversized]):
            with pytest.raises(IpfsException, match='Failed to fetch IPFS data'):
                await client.fetch_bytes(SMALL_CID)


_GATEWAY_FORMAT_PARAMS = 'cid, body, response_format, media_type, wrong_media_type, description'
_GATEWAY_FORMAT_CASES = [
    pytest.param(
        ABC_CID, RAW_CONTENT, 'raw', RAW_CONTENT_TYPE, CAR_CONTENT_TYPE, 'raw block', id='raw'
    ),
    pytest.param(SMALL_CID, SMALL_CAR, 'car', CAR_CONTENT_TYPE, RAW_CONTENT_TYPE, 'CAR', id='v0'),
    pytest.param(
        DAG_PB_CID_V1, SMALL_CAR, 'car', CAR_CONTENT_TYPE, 'application/json', 'CAR', id='dag-pb-v1'
    ),
]


@pytest.mark.parametrize(_GATEWAY_FORMAT_PARAMS, _GATEWAY_FORMAT_CASES)
class TestIpfsFetchClientGatewayFormat:
    async def test_requests_format_matching_cid_codec(
        self,
        cid: str,
        body: bytes,
        response_format: str,
        media_type: str,
        wrong_media_type: str,
        description: str,
    ) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT])
        response = _FakeGetResponse(body, content_type=media_type)
        with mock.patch.object(ClientSession, 'get', side_effect=[response]) as get:
            data = await client.fetch_bytes(cid)

        assert data == (RAW_CONTENT if response_format == 'raw' else SMALL_CONTENT)
        get.assert_called_once_with(
            f'{ENDPOINT}/ipfs/{cid}?format={response_format}', headers={'Accept': media_type}
        )

    async def test_wrong_content_type_is_rejected(
        self,
        cid: str,
        body: bytes,
        response_format: str,
        media_type: str,
        wrong_media_type: str,
        description: str,
    ) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT])
        response = _FakeGetResponse(body, content_type=wrong_media_type)
        with mock.patch.object(ClientSession, 'get', side_effect=[response]):
            with pytest.raises(
                IpfsException, match=f'Endpoint {ENDPOINT} did not serve a {description}'
            ):
                await client._http_gateway_fetch_bytes(ENDPOINT, CID.decode(cid), timeout=60)

    async def test_content_type_with_parameters_is_accepted(
        self,
        cid: str,
        body: bytes,
        response_format: str,
        media_type: str,
        wrong_media_type: str,
        description: str,
    ) -> None:
        response = _FakeGetResponse(body, content_type=f'{media_type}; charset=binary')
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT])
        with mock.patch.object(ClientSession, 'get', side_effect=[response]):
            assert await client.fetch_bytes(cid)

    async def test_content_length_over_limit_is_rejected(
        self,
        cid: str,
        body: bytes,
        response_format: str,
        media_type: str,
        wrong_media_type: str,
        description: str,
    ) -> None:
        response = _FakeGetResponse(body, content_type=media_type)
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT], max_content_size=len(body) - 1)
        with mock.patch.object(ClientSession, 'get', side_effect=[response]):
            with pytest.raises(
                IpfsException,
                match=f'Endpoint {ENDPOINT} declared a {description} of {len(body)} bytes',
            ):
                await client._http_gateway_fetch_bytes(ENDPOINT, CID.decode(cid), timeout=60)

    async def test_body_over_limit_without_content_length_is_rejected(
        self,
        cid: str,
        body: bytes,
        response_format: str,
        media_type: str,
        wrong_media_type: str,
        description: str,
    ) -> None:
        response = _FakeGetResponse(body, content_type=media_type, content_length=None)
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT], max_content_size=len(body) - 1)
        with mock.patch.object(ClientSession, 'get', side_effect=[response]):
            with pytest.raises(
                IpfsException,
                match=f'Endpoint {ENDPOINT} sent a {description} exceeding the limit',
            ):
                await client._http_gateway_fetch_bytes(ENDPOINT, CID.decode(cid), timeout=60)

    async def test_body_at_limit_is_accepted(
        self,
        cid: str,
        body: bytes,
        response_format: str,
        media_type: str,
        wrong_media_type: str,
        description: str,
    ) -> None:
        response = _FakeGetResponse(body, content_type=media_type)
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT], max_content_size=len(body))
        with mock.patch.object(ClientSession, 'get', side_effect=[response]):
            assert await client.fetch_bytes(cid)


class TestIpfsFetchClientRawCid:
    async def test_multi_chunk_block_is_returned(self) -> None:
        content = bytes(range(256)) * 1000  # larger than one gateway read chunk
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT])
        with mock.patch.object(ClientSession, 'get', side_effect=[_raw_response(content)]):
            data = await client.fetch_bytes(str(compute_cid(content)))

        assert data == content

    async def test_tampered_block_raises(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT])
        with mock.patch.object(ClientSession, 'get', side_effect=[_raw_response(b'abd')]):
            with pytest.raises(IpfsException, match='Raw block verification failed'):
                await client._http_gateway_fetch_bytes(ENDPOINT, CID.decode(ABC_CID), timeout=60)

    async def test_tampered_block_falls_through_to_next_endpoint_and_logs_failing_one(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['https://one', 'https://two'])
        with mock.patch.object(
            ClientSession,
            'get',
            side_effect=[_raw_response(b'abd'), _raw_response(RAW_CONTENT)],
        ) as get:
            data = await client.fetch_bytes(ABC_CID)

        assert data == RAW_CONTENT
        assert get.call_args_list[1].args == (f'https://two/ipfs/{ABC_CID}?format=raw',)
        warnings = [record for record in caplog.records if record.levelname == 'WARNING']
        assert len(warnings) == 1
        assert 'https://one' in warnings[0].getMessage()
        assert 'https://two' not in warnings[0].getMessage()

    async def test_base58btc_cid_is_fetched_and_verified(self) -> None:
        cid = str(CID.decode(ABC_CID).set(base='base58btc'))
        assert cid.startswith('z')
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT])
        with mock.patch.object(
            ClientSession, 'get', side_effect=[_raw_response(RAW_CONTENT)]
        ) as get:
            data = await client.fetch_bytes(cid)

        assert data == RAW_CONTENT
        assert get.call_args.args[0].endswith('?format=raw')

    async def test_rpc_node_exports_car_for_raw_cid(self) -> None:
        car = _single_block_car(CID.decode(ABC_CID), RAW_CONTENT)
        client = IpfsFetchClient(ipfs_endpoints=['/dns/node/tcp/5001'])
        rpc_client = _FakeIpfsRpcClient(dag_export=car)
        with mock.patch('sw_utils.ipfs.ipfshttpclient.connect', return_value=rpc_client):
            data = await client.fetch_bytes(ABC_CID)

        assert data == RAW_CONTENT
        rpc_client.dag.export.assert_called_once()


class TestIpfsFetchClientInvalidHash:
    @pytest.mark.parametrize('ipfs_hash', ['not-a-cid', 'ipfs://not-a-cid', 'Qm'])
    async def test_invalid_hash_raises_value_error_without_request_or_retry(
        self, ipfs_hash: str
    ) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT])  # default retry_timeout is 120 s
        with mock.patch.object(ClientSession, 'get') as get:
            with pytest.raises(ValueError, match='Invalid IPFS hash'):
                await client.fetch_bytes(ipfs_hash)
        get.assert_not_called()

    async def test_ipfs_prefix_is_stripped_before_decoding(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT])
        with mock.patch.object(ClientSession, 'get', side_effect=[_raw_response(RAW_CONTENT)]):
            assert await client.fetch_bytes(f'ipfs://{ABC_CID}') == RAW_CONTENT


class TestIpfsFetchClientTimeouts:
    async def test_gateway_uses_client_timeout_by_default(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT], timeout=7)
        with (
            mock.patch('sw_utils.ipfs.ClientTimeout', wraps=aiohttp.ClientTimeout) as timeout,
            mock.patch.object(ClientSession, 'get', side_effect=[_raw_response(RAW_CONTENT)]),
        ):
            assert await client.fetch_bytes(ABC_CID) == RAW_CONTENT

        timeout.assert_called_once_with(7)

    @pytest.mark.parametrize('method', ['fetch_bytes', 'fetch_json'])
    async def test_gateway_uses_per_call_timeout(self, method: str) -> None:
        content = b'{"a": 1}'
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT], timeout=7)
        with (
            mock.patch('sw_utils.ipfs.ClientTimeout', wraps=aiohttp.ClientTimeout) as timeout,
            mock.patch.object(ClientSession, 'get', side_effect=[_raw_response(content)]),
        ):
            await getattr(client, method)(str(compute_cid(content)), timeout=3)

        timeout.assert_called_once_with(3)

    async def test_rpc_uses_per_call_timeout(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['/dns/node/tcp/5001'], timeout=7)
        rpc_client = _FakeIpfsRpcClient(dag_export=SMALL_CAR)
        with mock.patch('sw_utils.ipfs.ipfshttpclient.connect', return_value=rpc_client):
            assert await client.fetch_bytes(SMALL_CID, timeout=3) == SMALL_CONTENT

        rpc_client.dag.export.assert_called_once_with(SMALL_CID, timeout=3)

    async def test_per_call_retry_timeout_overrides_client_default(self) -> None:
        # The client would retry for 120 s; retry_timeout=0 makes the call fail after one pass.
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT], retry_timeout=120)
        with mock.patch.object(ClientSession, 'get', side_effect=IpfsException('down')) as get:
            with pytest.raises(IpfsException, match='Failed to fetch IPFS data'):
                await client.fetch_bytes(SMALL_CID, retry_timeout=0)

        get.assert_called_once()


class TestIpfsFetchClientUnparseableCar:
    async def test_gateway_error_instead_of_blocks_is_reported(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[ENDPOINT])
        response = _FakeGetResponse(GATEWAY_ERROR_CAR)
        with mock.patch.object(ClientSession, 'get', side_effect=[response]):
            with pytest.raises(IpfsException, match='CAR verification failed') as exc_info:
                # A raw CID would not be fetched as a CAR, so use a CID that is.
                await client._http_gateway_fetch_bytes(ENDPOINT, CID.decode(SMALL_CID), timeout=60)

        assert f'[Gateway Error: {GATEWAY_ERROR_MESSAGE}]' in str(exc_info.value)

    async def test_real_truncated_response_is_never_success(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=[])
        with pytest.raises(IpfsException, match='CAR verification failed') as exc_info:
            await client._decode_car(CID.decode(GATEWAY_ERROR_CID), GATEWAY_ERROR_CAR)

        assert f'[Gateway Error: {GATEWAY_ERROR_MESSAGE}]' in str(exc_info.value)

    async def test_falls_through_to_next_endpoint(self) -> None:
        client = IpfsFetchClient(ipfs_endpoints=['https://one', 'https://two'])
        with mock.patch.object(
            ClientSession,
            'get',
            side_effect=[_FakeGetResponse(GATEWAY_ERROR_CAR), _FakeGetResponse(SMALL_CAR)],
        ):
            data = await client.fetch_bytes(SMALL_CID)

        assert data == SMALL_CONTENT


class _FakePostResponse:
    def __init__(self, payload: dict | None = None, status: int = 200) -> None:
        self._payload = payload or {}
        self.status = status

    async def __aenter__(self) -> '_FakePostResponse':
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        return None

    def raise_for_status(self) -> None:
        if self.status >= 400:
            raise aiohttp.ClientResponseError(
                request_info=mock.Mock(), history=(), status=self.status
            )

    async def json(self) -> dict:
        return self._payload


def _find_posted_field(form_data: aiohttp.FormData, name: str) -> tuple[Any, Any, Any]:
    for type_options, headers, value in form_data._fields:
        if type_options.get('name') == name:
            return type_options, headers, value
    raise AssertionError(f'field {name} not found')


def _read_posted_field(form_data: aiohttp.FormData, name: str) -> Any:
    return _find_posted_field(form_data, name)[2]


class TestFilebaseUploadClient:
    async def test_upload_bytes_posts_file_and_returns_hash(self) -> None:
        client = FilebaseUploadClient(api_token='my-token')
        response = _FakePostResponse({'Name': 'small.json', 'Hash': ABC_CID, 'Size': '3'})
        with mock.patch.object(ClientSession, 'post', autospec=True, return_value=response) as post:
            ipfs_hash = await client.upload_bytes(b'abc')

        assert ipfs_hash == ABC_CID
        session, _, kwargs = post.call_args.args[0], post.call_args.args[1:], post.call_args.kwargs
        assert kwargs['url'] == 'https://rpc.filebase.io/api/v0/add'
        assert kwargs['params'] == {'cid-version': '1'}
        type_options, headers, value = _find_posted_field(kwargs['data'], 'file')
        assert value == b'abc'
        assert type_options['filename'] == 'file'
        assert headers['Content-Type'] == 'application/octet-stream'
        assert session.headers == {'Authorization': 'Bearer my-token'}

    async def test_upload_json_serialises_with_dump_json(self) -> None:
        client = FilebaseUploadClient(api_token='token')
        data = [{'a': 'b'}]
        json_cid = str(compute_cid(_dump_json(data)))
        response = _FakePostResponse({'Hash': json_cid})
        with mock.patch.object(ClientSession, 'post', return_value=response) as post:
            ipfs_hash = await client.upload_json(data)

        assert ipfs_hash == json_cid
        _, kwargs = post.call_args
        assert _read_posted_field(kwargs['data'], 'file') == _dump_json(data)

    async def test_upload_bytes_raises_on_cid_mismatch(self) -> None:
        client = FilebaseUploadClient(api_token='token')
        response = _FakePostResponse({'Hash': WRONG_CID})
        with mock.patch.object(ClientSession, 'post', return_value=response):
            with pytest.raises(IpfsException, match='content hashes to'):
                await client.upload_bytes(b'abc')

    async def test_upload_bytes_raises_on_undecodable_cid(self) -> None:
        client = FilebaseUploadClient(api_token='token')
        response = _FakePostResponse({'Hash': 'not-a-cid!!'})
        with mock.patch.object(ClientSession, 'post', return_value=response):
            with pytest.raises(IpfsException, match='undecodable CID'):
                await client.upload_bytes(b'abc')

    async def test_upload_bytes_raises_on_cid_version_mismatch(self) -> None:
        # A CIDv0 response is never equal to the CIDv1 we requested, even with a matching digest.
        client = FilebaseUploadClient(api_token='token')
        v0_cid = str(CID('base58btc', 0, 'dag-pb', compute_cid(b'abc').digest))
        response = _FakePostResponse({'Hash': v0_cid})
        with mock.patch.object(ClientSession, 'post', return_value=response):
            with pytest.raises(IpfsException, match='content hashes to'):
                await client.upload_bytes(b'abc')

    async def test_remove_posts_to_pin_rm_with_arg(self) -> None:
        client = FilebaseUploadClient(api_token='token')
        response = _FakePostResponse({'Pins': ['bafkreitest']})
        with mock.patch.object(ClientSession, 'post', return_value=response) as post:
            await client.remove('bafkreitest')

        _, kwargs = post.call_args
        assert kwargs['url'] == 'https://rpc.filebase.io/api/v0/pin/rm'
        assert kwargs['params'] == {'arg': 'bafkreitest'}

    async def test_upload_bytes_raises_on_empty_data(self) -> None:
        client = FilebaseUploadClient(api_token='token')
        with pytest.raises(ValueError, match='Empty data provided'):
            await client.upload_bytes(b'')

    async def test_upload_json_raises_on_empty_data(self) -> None:
        client = FilebaseUploadClient(api_token='token')
        with pytest.raises(ValueError, match='Empty data provided'):
            await client.upload_json([])

    async def test_remove_raises_on_empty_hash(self) -> None:
        client = FilebaseUploadClient(api_token='token')
        with pytest.raises(ValueError, match='Empty IPFS hash provided'):
            await client.remove('')

    async def test_upload_bytes_raises_client_response_error_on_error_status(self) -> None:
        client = FilebaseUploadClient(api_token='token')
        response = _FakePostResponse(status=401)
        with mock.patch.object(ClientSession, 'post', return_value=response):
            with pytest.raises(aiohttp.ClientResponseError):
                await client.upload_bytes(b'abc')

    async def test_remove_raises_client_response_error_on_error_status(self) -> None:
        client = FilebaseUploadClient(api_token='token')
        response = _FakePostResponse(status=500)
        with mock.patch.object(ClientSession, 'post', return_value=response):
            with pytest.raises(aiohttp.ClientResponseError):
                await client.remove('bafkreitest')


class TestPinataUploadClient:
    async def test_upload_bytes_posts_file_and_returns_hash(self) -> None:
        client = PinataUploadClient(api_key='my-key', secret_key='my-secret')
        response = _FakePostResponse({'IpfsHash': ABC_CID})
        with mock.patch.object(ClientSession, 'post', return_value=response) as post:
            ipfs_hash = await client.upload_bytes(b'abc')

        assert ipfs_hash == ABC_CID
        _, kwargs = post.call_args
        assert kwargs['url'] == 'https://api.pinata.cloud/pinning/pinFileToIPFS'
        type_options, headers, value = _find_posted_field(kwargs['data'], 'file')
        assert value == b'abc'
        assert type_options['filename'] == 'file'
        assert headers['Content-Type'] == 'application/octet-stream'
        assert _read_posted_field(kwargs['data'], 'pinataOptions') == '{"cidVersion": 1}'

    async def test_upload_bytes_raises_on_cid_mismatch(self) -> None:
        client = PinataUploadClient(api_key='my-key', secret_key='my-secret')
        response = _FakePostResponse({'IpfsHash': WRONG_CID})
        with mock.patch.object(ClientSession, 'post', return_value=response):
            with pytest.raises(IpfsException, match='content hashes to'):
                await client.upload_bytes(b'abc')

    async def test_upload_bytes_raises_on_undecodable_cid(self) -> None:
        client = PinataUploadClient(api_key='my-key', secret_key='my-secret')
        response = _FakePostResponse({'IpfsHash': 'not-a-cid!!'})
        with mock.patch.object(ClientSession, 'post', return_value=response):
            with pytest.raises(IpfsException, match='undecodable CID'):
                await client.upload_bytes(b'abc')

    async def test_upload_bytes_raises_on_cid_version_mismatch(self) -> None:
        # A CIDv0 response is never equal to the CIDv1 we requested, even with a matching digest.
        client = PinataUploadClient(api_key='my-key', secret_key='my-secret')
        v0_cid = str(CID('base58btc', 0, 'dag-pb', compute_cid(b'abc').digest))
        response = _FakePostResponse({'IpfsHash': v0_cid})
        with mock.patch.object(ClientSession, 'post', return_value=response):
            with pytest.raises(IpfsException, match='content hashes to'):
                await client.upload_bytes(b'abc')


class _FakeIpfsUploadRpcClient:
    def __init__(self, *, add_bytes_return: str) -> None:
        self.add_bytes = mock.Mock(return_value=add_bytes_return)
        self.pin = mock.Mock()

    def __enter__(self) -> '_FakeIpfsUploadRpcClient':
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None


class TestIpfsUploadClient:
    async def test_upload_bytes_pins_and_returns_verified_hash(self) -> None:
        client = IpfsUploadClient(endpoint='/dns/node/tcp/5001')
        rpc_client = _FakeIpfsUploadRpcClient(add_bytes_return=ABC_CID)
        with mock.patch('sw_utils.ipfs.ipfshttpclient.connect', return_value=rpc_client):
            ipfs_hash = await client.upload_bytes(b'abc')

        assert ipfs_hash == ABC_CID
        _, add_kwargs = rpc_client.add_bytes.call_args
        # Kubo pins on `add` by default; verify it was explicitly disabled there.
        assert add_kwargs['opts']['pin'] == 'false'
        rpc_client.pin.add.assert_called_once_with(ABC_CID)

    async def test_upload_json_pins_and_returns_verified_hash(self) -> None:
        client = IpfsUploadClient(endpoint='/dns/node/tcp/5001')
        data = [{'a': 'b'}]
        json_cid = str(compute_cid(_dump_json(data)))
        rpc_client = _FakeIpfsUploadRpcClient(add_bytes_return=json_cid)
        with mock.patch('sw_utils.ipfs.ipfshttpclient.connect', return_value=rpc_client):
            ipfs_hash = await client.upload_json(data)

        assert ipfs_hash == json_cid
        add_args, _ = rpc_client.add_bytes.call_args
        assert add_args[0] == _dump_json(data)
        rpc_client.pin.add.assert_called_once_with(json_cid)

    async def test_upload_bytes_raises_on_cid_mismatch_and_does_not_pin(self) -> None:
        client = IpfsUploadClient(endpoint='/dns/node/tcp/5001')
        rpc_client = _FakeIpfsUploadRpcClient(add_bytes_return=WRONG_CID)
        with mock.patch('sw_utils.ipfs.ipfshttpclient.connect', return_value=rpc_client):
            with pytest.raises(IpfsException, match='content hashes to'):
                await client.upload_bytes(b'abc')
        rpc_client.pin.add.assert_not_called()

    async def test_upload_bytes_raises_on_undecodable_cid_and_does_not_pin(self) -> None:
        client = IpfsUploadClient(endpoint='/dns/node/tcp/5001')
        rpc_client = _FakeIpfsUploadRpcClient(add_bytes_return='not-a-cid!!')
        with mock.patch('sw_utils.ipfs.ipfshttpclient.connect', return_value=rpc_client):
            with pytest.raises(IpfsException, match='undecodable CID'):
                await client.upload_bytes(b'abc')
        rpc_client.pin.add.assert_not_called()

    async def test_upload_bytes_raises_on_cid_version_mismatch_and_does_not_pin(self) -> None:
        # A CIDv0 response is never equal to the CIDv1 we requested, even with a matching digest.
        client = IpfsUploadClient(endpoint='/dns/node/tcp/5001')
        v0_cid = str(CID('base58btc', 0, 'dag-pb', compute_cid(b'abc').digest))
        rpc_client = _FakeIpfsUploadRpcClient(add_bytes_return=v0_cid)
        with mock.patch('sw_utils.ipfs.ipfshttpclient.connect', return_value=rpc_client):
            with pytest.raises(IpfsException, match='content hashes to'):
                await client.upload_bytes(b'abc')
        rpc_client.pin.add.assert_not_called()


class TestVerifyUploadedCid:
    def test_accepts_ipfs_uri_prefix_and_returns_bare_canonical_cid(self) -> None:
        assert _verify_uploaded_cid(b'abc', f'ipfs://{ABC_CID}') == ABC_CID

    def test_accepts_ipfs_path_prefix_and_returns_bare_canonical_cid(self) -> None:
        assert _verify_uploaded_cid(b'abc', f'/ipfs/{ABC_CID}') == ABC_CID

    def test_canonicalises_a_different_base_to_base32(self) -> None:
        base36_cid = str(CID.decode(ABC_CID).set(base='base36'))
        assert _verify_uploaded_cid(b'abc', base36_cid) == ABC_CID

    def test_canonicalises_uppercase_base32(self) -> None:
        assert _verify_uploaded_cid(b'abc', ABC_CID.upper()) == ABC_CID


def _client_response_error_with_leaking_header() -> ClientResponseError:
    # repr() of ClientResponseError includes request_info.headers, so a naive
    # `logger.error(repr(exc))` would leak an Authorization header into logs.
    headers = CIMultiDictProxy(CIMultiDict({'Authorization': 'Bearer SECRET-TOKEN'}))
    request_info = RequestInfo(URL('https://example.com'), 'POST', headers)
    return ClientResponseError(request_info, (), status=401, message='Unauthorized')


class _FailingUploadClient(BaseUploadClient):
    async def upload_bytes(self, data: bytes) -> str:
        raise _client_response_error_with_leaking_header()

    async def upload_json(self, data: dict | list) -> str:
        raise _client_response_error_with_leaking_header()

    async def remove(self, ipfs_hash: str) -> None:
        raise _client_response_error_with_leaking_header()


class TestIpfsMultiUploadClient:
    async def test_upload_bytes_does_not_log_leaked_credentials_on_failure(self) -> None:
        client = IpfsMultiUploadClient(
            upload_clients=[_FailingUploadClient(), _FailingUploadClient()], retry_timeout=0
        )
        with mock.patch('sw_utils.ipfs.logger.error') as error:
            with pytest.raises(IpfsException, match='Upload to all clients has failed'):
                await client.upload_bytes(b'data')

        assert error.call_count == 2
        for call in error.call_args_list:
            formatted_message = call.args[0] % call.args[1:]
            assert 'SECRET-TOKEN' not in formatted_message

    async def test_upload_bytes_ignores_client_with_wrong_cid(self) -> None:
        # The client that returns a wrong CID fails its own verification and is excluded;
        # the first client that returns a verified hash wins.
        client = IpfsMultiUploadClient(
            upload_clients=[
                FilebaseUploadClient(api_token='token-1'),
                FilebaseUploadClient(api_token='token-2'),
                FilebaseUploadClient(api_token='token-3'),
            ],
            retry_timeout=0,
        )
        responses = [
            _FakePostResponse({'Hash': ABC_CID}),
            _FakePostResponse({'Hash': ABC_CID}),
            _FakePostResponse({'Hash': WRONG_CID}),
        ]
        with mock.patch.object(ClientSession, 'post', side_effect=responses):
            ipfs_hash = await client.upload_bytes(b'abc')

        assert ipfs_hash == ABC_CID

    async def test_upload_bytes_returns_hash_when_only_one_client_verifies(
        self,
    ) -> None:
        # Both failing clients raise before their response is trusted, leaving only the one
        # client whose CID verification succeeded.
        client = IpfsMultiUploadClient(
            upload_clients=[
                FilebaseUploadClient(api_token='token-1'),
                FilebaseUploadClient(api_token='token-2'),
                FilebaseUploadClient(api_token='token-3'),
            ],
            retry_timeout=0,
        )
        responses = [
            _FakePostResponse({'Hash': WRONG_CID}),
            _FakePostResponse({'Hash': 'not-a-cid!!'}),
            _FakePostResponse({'Hash': ABC_CID}),
        ]
        with mock.patch.object(ClientSession, 'post', side_effect=responses):
            ipfs_hash = await client.upload_bytes(b'abc')

        assert ipfs_hash == ABC_CID

    async def test_upload_bytes_raises_when_all_clients_fail(self) -> None:
        client = IpfsMultiUploadClient(
            upload_clients=[
                FilebaseUploadClient(api_token='token-1'),
                FilebaseUploadClient(api_token='token-2'),
                FilebaseUploadClient(api_token='token-3'),
            ],
            retry_timeout=0,
        )
        responses = [
            _FakePostResponse({'Hash': WRONG_CID}),
            _FakePostResponse({'Hash': 'not-a-cid!!'}),
            _FakePostResponse({'Hash': WRONG_CID}),
        ]
        with mock.patch.object(ClientSession, 'post', side_effect=responses):
            with pytest.raises(IpfsException, match='Upload to all clients has failed'):
                await client.upload_bytes(b'abc')
