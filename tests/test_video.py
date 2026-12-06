from camera_viewer.video import options_for_stream, redact_error


def test_video_options_rtsp():
    assert options_for_stream('rtsp://192.0.2.10:554/live', 'udp')['rtsp_transport'] == 'udp'
    assert options_for_stream('rtsp://192.0.2.10:554/live', 'tcp')['rtsp_transport'] == 'tcp'
    assert 'rtsp_transport' not in options_for_stream('http://192.0.2.10/mjpeg')


def test_tls_options():
    assert options_for_stream('https://192.0.2.10/feed', verify_tls=True)['tls_verify'] == '1'
    assert options_for_stream('https://192.0.2.10/feed', verify_tls=False)['tls_verify'] == '0'


def test_redact_error():
    url = 'rtsp://192.0.2.1/live'
    err = ValueError('Cannot connect to rtsp://testuser:topsecret@192.0.2.1/live (topsecret)')
    msg = redact_error(err, url, 'testuser', 'topsecret')
    assert 'topsecret' not in msg
    assert 'testuser' not in msg
