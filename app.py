#!/usr/bin/env python3
"""
Free Fire Login History API - Made by RIZER
Credit: VAIBHAV
"""

import os
import requests
import gzip
import hashlib
from datetime import datetime
from flask import Flask, request, jsonify
from flask_cors import CORS  # optional, for cross-origin support

# Correct payload (SHA-348 hash derived)
PAYLOAD_BYTES = bytes.fromhex(
    '31574468e21173866b9680a6ffb84e35e109c6850b919d09168148778839f3ed'
    '6696f58d4ec4c105a40b1063ecf5bb56'
)

# All known server URLs (unique)
SERVER_URLS = [
    "https://client.ind.freefiremobile.com",
    "https://clientbp.ggblueshark.com",
    "https://clientbp.ggpolarbear.com",
    "https://clientbp.ggwhitehawk.com",
    "https://client.us.freefiremobile.com",
]

app = Flask(__name__)
CORS(app)  # enable CORS if needed


class FreeFireLoginHistory:
    def __init__(self, jwt_token, base_url):
        self.token = jwt_token
        self.base_url = base_url
        self.headers = {
            'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 10; V2065A Build/QP1A.190711.020)',
            'Connection': 'Keep-Alive',
            'Accept-Encoding': 'gzip',
            'Authorization': f'Bearer {jwt_token}',
            'X-Unity-Version': '2018.4.11f1',
            'X-GA': 'v1 1',
            'ReleaseVersion': 'OB52',
            'Content-Type': 'application/x-www-form-urlencoded'
        }

    def try_fetch(self):
        """Try once with this server, return (success, data_or_error_message)."""
        url = f"{self.base_url}/GetLoginHistory"
        try:
            response = requests.post(
                url,
                headers=self.headers,
                data=PAYLOAD_BYTES,
                timeout=10  # Quick attempt per server
            )
            if response.status_code == 200:
                data = response.content
                if data[:2] == b'\x1f\x8b':
                    data = gzip.decompress(data)
                return True, data
            else:
                return False, f"HTTP {response.status_code}"
        except Exception as e:
            return False, str(e)

    @staticmethod
    def decode_varint(data, pos):
        result = 0
        shift = 0
        while pos < len(data):
            byte = data[pos]
            pos += 1
            result |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                break
            shift += 7
        return result, pos

    def parse_protobuf(self, data):
        logins = []
        pos = 0
        while pos < len(data):
            try:
                if data[pos] != 0x0A:
                    pos += 1
                    continue
                pos += 1
                entry_len, pos = self.decode_varint(data, pos)
                entry_end = pos + entry_len
                login = {}
                while pos < entry_end and pos < len(data):
                    tag = data[pos]
                    pos += 1
                    field_num = tag >> 3
                    wire_type = tag & 0x07
                    if wire_type == 0:
                        value, pos = self.decode_varint(data, pos)
                        if field_num == 1:
                            login['timestamp'] = value
                            try:
                                dt = datetime.fromtimestamp(value)
                                login['time'] = dt.strftime('%Y-%m-%d %H:%M:%S')
                            except:
                                login['time'] = 'Invalid'
                        elif field_num == 2:
                            login['field2'] = value
                    elif wire_type == 2:
                        str_len, pos = self.decode_varint(data, pos)
                        if pos + str_len <= len(data):
                            value = data[pos:pos+str_len].decode('utf-8', errors='ignore')
                            if field_num == 3:
                                login['device'] = value
                            elif field_num == 4:
                                login['arch'] = value
                            pos += str_len
                if 'device' in login:
                    login.setdefault('timestamp', 0)
                    login.setdefault('time', 'Unknown')
                    login.setdefault('arch', 'Unknown')
                    login.setdefault('field2', 'N/A')
                    logins.append(login)
            except:
                pos += 1
                continue
        return logins


@app.route('/rizer', methods=['GET'])
def login_history():
    # Check for required parameters
    if 'loginhistory' not in request.args:
        return jsonify({
            'status': 'error',
            'message': 'Missing parameter: loginhistory',
            'credit': 'MADE BY RIZER : CREDIT : VAIBHAV'
        }), 400

    jwt_token = request.args.get('jwt_token')
    if not jwt_token:
        return jsonify({
            'status': 'error',
            'message': 'Missing jwt_token parameter',
            'credit': 'MADE BY RIZER : CREDIT : VAIBHAV'
        }), 400

    # Try all servers until one works
    for url in SERVER_URLS:
        ff = FreeFireLoginHistory(jwt_token, url)
        success, result = ff.try_fetch()
        if success:
            # Parse the protobuf data
            try:
                logins = ff.parse_protobuf(result)
            except Exception as e:
                return jsonify({
                    'status': 'error',
                    'message': f'Failed to parse response: {str(e)}',
                    'credit': 'MADE BY RIZER : CREDIT : VAIBHAV'
                }), 500

            return jsonify({
                'status': 'success',
                'server_used': url,
                'login_count': len(logins),
                'logins': logins,
                'credit': 'MADE BY RIZER : CREDIT : VAIBHAV'
            })

    # All servers failed
    return jsonify({
        'status': 'error',
        'message': 'All servers failed to respond. Check token or try again later.',
        'credit': 'MADE BY RIZER : CREDIT : VAIBHAV'
    }), 500


@app.route('/', methods=['GET'])
def index():
    return jsonify({
        'name': 'Free Fire Login History API',
        'endpoint': '/rizer?loginhistory&jwt_token=YOUR_TOKEN',
        'credit': 'MADE BY RIZER : CREDIT : VAIBHAV'
    })


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)