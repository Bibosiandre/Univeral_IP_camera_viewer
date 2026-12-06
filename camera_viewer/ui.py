"""PySide6 desktop UI with subnet discovery and Windows DPAPI camera catalogue."""
from __future__ import annotations

import os
import re
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from PySide6.QtCore import Qt, QObject, QThread, Signal, QUrl
from PySide6.QtGui import QImage, QPixmap, QFont, QDesktopServices, QIcon
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QFrame,
    QGridLayout, QGroupBox, QHBoxLayout, QLabel, QLineEdit, QListWidget, QInputDialog,
    QListWidgetItem, QMainWindow, QMessageBox, QPushButton, QPlainTextEdit,
    QSizePolicy, QSplitter, QTabWidget, QToolButton, QVBoxLayout, QWidget,
    QTableWidget, QTableWidgetItem, QHeaderView, QProgressBar
)

from .network import (
    Candidate, PRIORITY_VENDORS, VENDOR_PATHS, phased_candidates, credentials_url,
    http_get, parse_camera_host, public_url, display_url, scan_candidates
)
from .onvif import discover_streams
from .video import VideoWorker
from .ws_discovery import discover_lan
from .subnet_scan import parse_target, scan_subnet
from .catalog import CameraCatalog, local_passwords_supported, normalize_host


def application_icon_path() -> Path:
    """Find the app icon in both Python source runs and PyInstaller onefile EXEs."""
    root = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent.parent))
    return root / 'assets' / 'camera.png'


class VideoBus(QObject):
    # Send large raw frames without touching Qt widgets off the main thread.
    frame = Signal(int, bytes, int, int, int)
    status = Signal(int, str)
    error = Signal(int, str)


class ScanWorker(QThread):
    detected = Signal(int, object)
    info = Signal(int, str)
    finished_scan = Signal(int, int, bool, bool, bool)

    def __init__(self, host, scheme, http_port, rtsp_port, username, password,
                 verify_tls, preferred, extended, stop_on_auth=True, generation=0):
        super().__init__()
        self.host, self.scheme, self.http_port, self.rtsp_port = host, scheme, http_port, rtsp_port
        self.username, self.password, self.verify_tls = username, password, verify_tls
        self.preferred, self.extended = preferred, extended
        self.stop_on_auth = stop_on_auth
        self.generation = generation
        self.stop_flag = threading.Event()
        self.seen = set()
        self.lock = threading.Lock()
        self.count = 0
        self.auth_needed = False
        self.auth_rejected = False
        self.onvif_auth_rejected = False
        self.cancelled = False

    def _add(self, candidate):
        key = display_url(candidate.url)
        with self.lock:
            if key in self.seen:
                return
            self.seen.add(key)
            self.count += 1
        self.detected.emit(self.generation, candidate)
        if self.count >= 2:
            self.stop_flag.set()

    def _result(self, r):
        if self.stop_flag.is_set():
            return
        if r.success:
            self._add(r.candidate)
        elif r.auth_required:
            self.info.emit(self.generation, 'Авторизация RTSP/HTTP: ' + r.reason[:120])
            self._auth_challenge(rejected=r.auth_attempted)

    def _auth_challenge(self, rejected=False):
        self.auth_needed = True
        # No need to hammer password-protected endpoints anonymously.
        # Request credentials in the UI and restart the search authenticated.
        # Even one rejected authenticated request is enough to trigger camera lockout
        # on some Hikvision firmware. Never try other endpoints after a 401/403.
        self.auth_rejected = bool(self.username) and rejected
        self.stop_flag.set()

    def _onvif_auth_challenge(self):
        # Hikvision ONVIF often has a separate account: do not blacklist
        # valid RTSP credentials just because ONVIF returned 401/403.
        self.auth_needed = True
        self.onvif_auth_rejected = bool(self.username)
        self.stop_flag.set()

    def run(self):
        try:
            quick, wider = phased_candidates(self.host, self.http_port, self.rtsp_port,
                                               self.scheme, self.preferred, self.extended)
            self.info.emit(self.generation, f'Быстрая проверка приоритетных камер: {len(quick)} вариантов...')
            scan_candidates(quick, self.username, self.password, self.verify_tls,
                            on_result=self._result, stop=self.stop_flag, max_workers=1)
            # Once any usable RTSP stream is found, avoid probing a different
            # authentication service (ONVIF may use its own separate account).
            if not self.stop_flag.is_set() and self.count == 0:
                self.info.emit(self.generation, 'ONVIF: чтение Media1 / Media2 видеопрофилей...')
                ports = list(dict.fromkeys((self.http_port, 80, 8899, 8080, 8000)))
                if self.username:
                    # Never try a saved password on five different ONVIF ports.
                    ports = ports[:1]
                try:
                    streams = discover_streams(
                        self.host, ports, self.username, self.password, self.verify_tls,
                        self.scheme, lambda msg: self.info.emit(self.generation, msg), stop=self.stop_flag,
                        on_auth_required=self._onvif_auth_challenge
                    )
                    for candidate in streams:
                        if self.stop_flag.is_set():
                            break
                        self._add(candidate)
                except Exception as exc:
                    self.info.emit(self.generation, 'ONVIF: ' + type(exc).__name__)
            if self.extended and not self.stop_flag.is_set() and self.count == 0:
                self.info.emit(self.generation, f'Расширенный поиск: {len(wider)} RTSP / MJPEG / JPEG вариантов...')
                scan_candidates(wider, self.username, self.password, self.verify_tls,
                                on_result=self._result, stop=self.stop_flag, max_workers=1)
        except Exception as exc:
            self.info.emit(self.generation, 'Ошибка поиска: ' + type(exc).__name__ + ': ' + str(exc)[:100])
        self.finished_scan.emit(self.generation, self.count, self.auth_needed,
                                self.auth_rejected, self.onvif_auth_rejected)


class LanScanWorker(QThread):
    found = Signal(object)
    error = Signal(str)
    finished_count = Signal(int)

    def __init__(self):
        super().__init__()
        self.stop_flag = threading.Event()

    def run(self):
        try:
            devices = discover_lan(timeout=3.0, stopped=self.stop_flag)
            for device in devices:
                self.found.emit(device)
            self.finished_count.emit(len(devices))
        except OSError as exc:
            self.error.emit(f'{type(exc).__name__}: {exc}')
            self.finished_count.emit(0)


class LanDiscoveryDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle('Обнаружение ONVIF-камер в локальной сети')
        self.resize(610, 390)
        self.chosen_host = ''
        layout = QVBoxLayout(self)
        tip = QLabel('Поиск по WS-Discovery (UDP 3702, multicast), только по вашему нажатию.\n'
                     'Камеры в другой VLAN или с выключенным ONVIF могут не обнаружиться.')
        tip.setWordWrap(True)
        layout.addWidget(tip)
        self.devices = QListWidget()
        self.devices.itemDoubleClicked.connect(self.choose)
        layout.addWidget(self.devices)
        self.status = QLabel('Поиск камер...')
        layout.addWidget(self.status)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.select_button = buttons.addButton('Выбрать камеру', QDialogButtonBox.ButtonRole.AcceptRole)
        self.select_button.clicked.connect(self.choose)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.worker = LanScanWorker()
        self.worker.found.connect(self.add_device)
        self.worker.error.connect(self.status.setText)
        self.worker.finished_count.connect(self.done_scan)
        self.worker.start()

    def add_device(self, device):
        item = QListWidgetItem(f'{device.host}    •    {device.description[:80]}')
        item.setData(Qt.ItemDataRole.UserRole, device.host)
        item.setToolTip(device.endpoint)
        self.devices.addItem(item)
        if self.devices.count() == 1:
            self.devices.setCurrentItem(item)

    def done_scan(self, count):
        self.status.setText(f'Обнаружено устройств: {count}. Выберите камеру.' if count else
                            'Устройства не найдены. Укажите IP вручную или проверьте ONVIF/multicast.')

    def choose(self, _item=None):
        selected = self.devices.currentItem()
        if selected:
            self.chosen_host = selected.data(Qt.ItemDataRole.UserRole)
            self.accept()

    def closeEvent(self, event):
        self.worker.stop_flag.set()
        self.worker.wait(4200)
        super().closeEvent(event)

    def done(self, result):
        self.worker.stop_flag.set()
        self.worker.wait(4200)
        super().done(result)


class CredentialsDialog(QDialog):
    """Optional per-camera Windows DPAPI persistence chosen by the user."""
    def __init__(self, username='', password='', parent=None):
        super().__init__(parent)
        self.setWindowTitle('Авторизация на IP-камере')
        self.setMinimumWidth(430)
        layout = QVBoxLayout(self)
        tip = QLabel('Введите логин и пароль, если камера запросила авторизацию.\n'
                     'По умолчанию они действуют только до закрытия приложения.')
        tip.setWordWrap(True)
        layout.addWidget(tip)
        form = QFormLayout()
        self.login = QLineEdit(username)
        self.login.setPlaceholderText('Имя пользователя')
        self.password = QLineEdit(password)
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText('Пароль камеры')
        form.addRow('Логин:', self.login)
        form.addRow('Пароль:', self.password)
        layout.addLayout(form)
        reveal = QCheckBox('Показать пароль')
        reveal.toggled.connect(lambda enabled: self.password.setEchoMode(
            QLineEdit.EchoMode.Normal if enabled else QLineEdit.EchoMode.Password))
        layout.addWidget(reveal)
        self.remember = QCheckBox('Сохранить логин и пароль для этой камеры')
        self.remember.setToolTip('Пароль шифруется Windows DPAPI и доступен только вашей учётной записи Windows.')
        self.remember.setEnabled(local_passwords_supported())
        layout.addWidget(self.remember)
        if not local_passwords_supported():
            tip_platform = QLabel('Вне Windows сохранение паролей недоступно; данные останутся только в памяти.')
            tip_platform.setWordWrap(True)
            layout.addWidget(tip_platform)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                   QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText('Применить')
        anonymous = buttons.addButton('Без авторизации', QDialogButtonBox.ButtonRole.ActionRole)
        anonymous.clicked.connect(self.use_anonymous)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def use_anonymous(self):
        self.login.clear()
        self.password.clear()
        self.remember.setChecked(False)
        self.accept()


class SubnetScanWorker(QThread):
    found_host = Signal(object)
    progress = Signal(int, int)
    finished_scan = Signal(int, int)
    problem = Signal(str)

    def __init__(self, target, extended_ports=False):
        super().__init__()
        self.target = target
        self.extended_ports = extended_ports
        self.stop_flag = threading.Event()

    def run(self):
        try:
            done, found = scan_subnet(
                self.target, self.found_host.emit,
                lambda completed, total: self.progress.emit(completed, total),
                stopped=self.stop_flag, extended_ports=self.extended_ports)
            self.finished_scan.emit(done, found)
        except Exception as exc:
            self.problem.emit(f'{type(exc).__name__}: {str(exc)[:160]}')
            self.finished_scan.emit(0, 0)


HELP_TEXT = """UNIVERSAL IP CAMERA VIEWER — СПРАВКА

1. ПРОСМОТР КАМЕРЫ
Введите IP камеры на главном экране, нажмите «Подключить».
Программа пробует RTSP, ONVIF, HTTP MJPEG и JPEG, в том числе распространённые адреса
ActiveCam/TRASSIR, Hikvision/HiWatch, AXIS, Dahua и других брендов.
При запросе авторизации вводите учётные данные конкретного устройства.
Найденные потоки показаны слева; двойной щелчок запускает выбранный.
Снимок сохраняет текущий кадр в PNG. Полный экран закрывается Escape.
«Открыть в браузере» запускает внешний браузер Windows.
ActiveX и Flash не поддерживаются, но прямое видео может работать без них.
ВАЖНО: если камера ответила 401/403 или отказала в авторизации, программа
прекращает автоматические повторы. Не запускайте многократный поиск по
заблокированной камере: дождитесь завершения блокировки по настройкам устройства.
Для Hikvision при необходимости укажите бренд и RTSP-путь вручную.

2. ПОИСК ПОДСЕТИ / VLAN
Откройте «Поиск подсети». Введите, например, 192.168.1.0.
Без маски проверяется 192.168.1.0/24 (узлы .1–.254).
Можно указать маску 255.255.255.0 либо CIDR 192.168.1.0/24.
Шлюз необязателен и носит справочный характер. Сканирование НЕ изменяет
маршруты Windows: для другой VLAN нужны маршрутизация и разрешения межсетевого экрана.
Поиск проверяет стандартные TCP-порты и RTSP-отклик без подбора паролей.
«RTSP подтверждён» — наиболее достоверный результат; другие узлы являются
кандидатами и могут оказаться не камерами.
Выделите IP и нажмите «Подключить» или «Сохранить выбранную».
Поиск ограничен 4096 адресами и числом параллельных запросов.
«ONVIF в локальном сегменте» использует multicast и не проходит через обычный VLAN-маршрутизатор.

3. СОХРАНЁННЫЕ КАМЕРЫ
Список справа. «Сохранить текущую» добавляет IP под понятным названием;
кнопка переименования меняет его, «Удалить» убирает только запись из программы.
Двойной щелчок на сохранённой камере подставляет IP и запускает подключение.
При вводе логина и пароля есть галочка «Сохранить ...».
На Windows пароль защищён системным DPAPI для вашей учётной записи.
Кнопка «Забыть пароль» очищает сохранённый секрет (логин и камера остаются).

4. ИМПОРТ / ЭКСПОРТ JSON
Обычный JSON содержит имена, IP, логины и порты, но НИКОГДА не открытые пароли.
При экспорте можно включить пароли: они шифруются AES-256-GCM по отдельной
парольной фразе. Передайте пароль сотруднику другим защищённым каналом.
Импорт добавляет только отсутствующие IP. Существующие записи и их пароли
не изменяются. При импорте зашифрованного файла требуется парольная фраза.
Локальное шифрование паролей Windows DPAPI не переносится на другой компьютер;
для передачи с паролями используйте именно защищённый JSON.

5. ДОПОЛНИТЕЛЬНО / ДИАГНОСТИКА
«Дополнительные параметры» — ручной URL, HTTP/RTSP-порты, марка,
режим транспорта, сертификаты TLS, принудительное изменение авторизации.
«Диагностика» показывает результаты и ошибки соединения. Не передавайте
посторонним IP-адреса и служебные детали своей сети.

6. HIKVISION С НОВОЙ ПРОШИВКОЙ
В версии 2.3.3 поддерживается RTSP Digest SHA-256. Если камера его требует,
видео передаётся через локальный RTSP/TCP-адаптер в программу без VLC.
Настройки безопасности камеры изменять не нужно.
При отказе 401/403 попытки с теми же данными останавливаются, чтобы не
заблокировать устройство. Другая учётная запись может потребоваться для ONVIF.
Если поток не открывается, проверьте права Live View, порт RTSP, настройки
ONVIF и кодек. Не повторяйте вход многократно, если камера заблокировала IP.

ОГРАНИЧЕНИЯ
Это диагностический просмотрщик, не видеорегистратор. Не все камеры
поддерживают RTSP/ONVIF; проприетарные ActiveX-only потоки могут не работать.
Сканирование следует запускать только в разрешённых корпоративных подсетях.
"""


class HelpDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle('Справка — Universal IP Camera Viewer')
        self.resize(750, 650)
        layout = QVBoxLayout(self)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.text.setPlainText(HELP_TEXT)
        layout.addWidget(self.text)
        close = QPushButton('Закрыть')
        close.clicked.connect(self.accept)
        layout.addWidget(close)

class SnapshotWorker(QThread):
    frame = Signal(bytes)
    problem = Signal(str)

    def __init__(self, url, username, password, verify_tls, interval=1.0):
        super().__init__()
        self.url = url
        self.username, self.password = username, password
        self.verify_tls = verify_tls
        self.interval = interval
        self.stop_flag = threading.Event()

    def run(self):
        previous_error = ''
        while not self.stop_flag.is_set():
            try:
                with http_get(self.url, self.username, self.password, timeout=3,
                              verify_tls=self.verify_tls, stream=True) as response:
                    if response.status_code in (401, 403):
                        # A periodic JPEG refresh must never retry a denied login.
                        self.problem.emit(f'HTTP {response.status_code}: авторизация отклонена; обновление остановлено')
                        return
                    response.raise_for_status()
                    content_type = response.headers.get('Content-Type', '').lower()
                    if 'multipart/' in content_type or 'video/' in content_type:
                        raise ValueError('Это MJPEG/видеопоток. Снимите флажок «Обновлять JPEG»')
                    buffer = bytearray()
                    for block in response.iter_content(chunk_size=64 * 1024):
                        if self.stop_flag.is_set():
                            break
                        buffer.extend(block)
                        if len(buffer) > 20 * 1024 * 1024:
                            raise ValueError('Изображение слишком большое')
                        # A few broken old cameras do not close JPEG HTTP responses.
                        if buffer.startswith(b'\xff\xd8') and b'\xff\xd9' in buffer[-65540:]:
                            break
                    if self.stop_flag.is_set():
                        break
                    if not buffer.startswith((b'\xff\xd8', b'\x89PNG')):
                        raise ValueError('Сервер не вернул JPEG/PNG')
                    self.frame.emit(bytes(buffer))
                    previous_error = ''
            except Exception as exc:
                # Never expose credentials or token-bearing URLs in JPEG errors.
                message = type(exc).__name__ + ': ' + str(exc)
                message = message.replace(self.url, display_url(self.url))
                for secret in (self.username, self.password):
                    if secret:
                        message = message.replace(secret, '***')
                message = message[:170]
                if message != previous_error:
                    self.problem.emit(message)
                    previous_error = message
            self.stop_flag.wait(self.interval)



class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('Universal IP Camera Viewer  •  2.3.3')
        self.setWindowIcon(QIcon(str(application_icon_path())))
        self.resize(1390, 850)
        self.setMinimumSize(1050, 650)
        self.video_worker = None
        self.catalog = None
        self.catalog_error = ''
        try:
            self.catalog = CameraCatalog()
        except (OSError, ValueError) as exc:
            self.catalog_error = str(exc)
        self.subnet_worker = None
        self.camera_username = ''
        self.camera_password = ''
        self.credentials_confirmed = False
        self._credentials_host = None
        self._scan_auth_retry = False
        self._scan_generation = 0
        self._rejected_credentials = set()
        self._play_auth_attempted = False
        self._active_candidate = None
        self.video_generation = 0
        self.video_bus = VideoBus(self)
        self.video_bus.frame.connect(self._video_frame)
        self.video_bus.status.connect(self._video_status)
        self.video_bus.error.connect(self._video_error)
        self.scan_worker = None
        self.snapshot_worker = None
        self.snapshot_pixmap = None
        self.mode = None
        self.current_url = None
        self._setup_ui()
        self._apply_theme()
        self.log('Программа запущена. Введите IP камеры или откройте поиск подсети.')
        if self.catalog_error:
            self.log('Каталог камер не загружен: ' + self.catalog_error)

    def _setup_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        outer = QVBoxLayout(root)
        outer.setContentsMargins(18, 14, 18, 12)
        outer.setSpacing(11)

        head = QHBoxLayout()
        head.setSpacing(10)
        heading = QLabel('Universal IP Camera Viewer')
        heading.setObjectName('heading')
        heading.setFont(QFont('Segoe UI', 17, QFont.Weight.DemiBold))
        head.addWidget(heading)
        head.addStretch()
        self.help_button = QPushButton('❔')
        self.help_button.setToolTip('Справка о программе и инструкции')
        self.help_button.setFixedSize(43, 39)
        self.help_button.clicked.connect(lambda: HelpDialog(self).exec())
        head.addWidget(self.help_button)
        self.theme_check = QCheckBox('Светлая тема')
        self.theme_check.stateChanged.connect(self._apply_theme)
        head.addWidget(self.theme_check)
        outer.addLayout(head)

        # The only input required for a normal connection is the camera IP.
        connection_card = QFrame()
        connection_card.setObjectName('connectionCard')
        card_layout = QVBoxLayout(connection_card)
        card_layout.setContentsMargins(14, 13, 14, 12)
        card_layout.setSpacing(9)
        connect_row = QHBoxLayout()
        connect_row.setSpacing(9)
        self.host_edit = QLineEdit()
        self.host_edit.setObjectName('hostInput')
        self.host_edit.setPlaceholderText('IP камеры — например, 192.168.1.100')
        self.host_edit.setClearButtonEnabled(True)
        self.host_edit.setMinimumHeight(41)
        self.host_edit.returnPressed.connect(self.start_scan)
        connect_row.addWidget(self.host_edit, 1)
        self.scan_button = QPushButton('Подключить')
        self.scan_button.setObjectName('primary')
        self.scan_button.setMinimumHeight(41)
        self.scan_button.clicked.connect(self.start_scan)
        connect_row.addWidget(self.scan_button)
        self.stop_button = QPushButton('Стоп')
        self.stop_button.setMinimumHeight(41)
        self.stop_button.clicked.connect(self.stop_all)
        connect_row.addWidget(self.stop_button)
        card_layout.addLayout(connect_row)

        self.scan_status = QLabel('Введите IP-адрес камеры, чтобы найти видеопоток.')
        self.scan_status.setObjectName('statusLine')
        self.scan_status.setWordWrap(True)
        card_layout.addWidget(self.scan_status)
        outer.addWidget(connection_card)

        # Engineering controls remain available, but are hidden by default.
        self.advanced_toggle = QToolButton()
        self.advanced_toggle.setObjectName('advancedToggle')
        self.advanced_toggle.setText('▸  Дополнительные параметры')
        self.advanced_toggle.setCheckable(True)
        self.advanced_toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
        self.advanced_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        outer.addWidget(self.advanced_toggle, 0, Qt.AlignmentFlag.AlignLeft)
        self.advanced_panel = QFrame()
        self.advanced_panel.setObjectName('advancedPanel')
        settings = QGridLayout(self.advanced_panel)
        settings.setContentsMargins(14, 14, 14, 14)
        settings.setHorizontalSpacing(12)
        settings.setVerticalSpacing(11)

        self.manual_edit = QLineEdit()
        self.manual_edit.setPlaceholderText('rtsp://IP:554/путь или http://IP/snapshot.jpg')
        settings.addWidget(QLabel('URL потока'), 0, 0)
        settings.addWidget(self.manual_edit, 0, 1, 1, 5)
        self.jpeg_check = QCheckBox('Это JPEG (обновлять)')
        settings.addWidget(self.jpeg_check, 0, 6, 1, 2)

        self.http_port_edit = QLineEdit('80')
        self.http_port_edit.setMaximumWidth(90)
        self.rtsp_port_edit = QLineEdit('554')
        self.rtsp_port_edit.setMaximumWidth(90)
        settings.addWidget(QLabel('HTTP-порт'), 1, 0)
        settings.addWidget(self.http_port_edit, 1, 1)
        settings.addWidget(QLabel('RTSP-порт'), 1, 2)
        settings.addWidget(self.rtsp_port_edit, 1, 3)
        self.brand_selector = QComboBox()
        self.brand_selector.addItem('Автоматически — все бренды')
        self.brand_selector.addItems(VENDOR_PATHS.keys())
        settings.addWidget(QLabel('Производитель'), 1, 4)
        settings.addWidget(self.brand_selector, 1, 5, 1, 3)

        self.extended_check = QCheckBox('Расширенный поиск')
        self.extended_check.setChecked(True)
        settings.addWidget(self.extended_check, 2, 0, 1, 2)
        self.transport = QComboBox()
        self.transport.addItems(['RTSP TCP', 'RTSP UDP', 'RTSP HTTP-туннель'])
        settings.addWidget(QLabel('Транспорт'), 2, 2)
        settings.addWidget(self.transport, 2, 3, 1, 2)
        self.tls_check = QCheckBox('Недоверенный HTTPS-сертификат')
        self.tls_check.setToolTip('Отключает проверку TLS для HTTP/ONVIF/JPEG/FFmpeg. '
                                   'Используйте только в доверенной локальной сети.')
        settings.addWidget(self.tls_check, 2, 5, 1, 3)
        self.auth_button = QPushButton('Изменить логин / пароль…')
        self.auth_button.clicked.connect(self._manual_credentials)
        settings.addWidget(self.auth_button, 3, 0, 1, 3)
        self.auth_status = QLabel('Без учётных данных')
        self.auth_status.setObjectName('muted')
        settings.addWidget(self.auth_status, 3, 3, 1, 5)
        self.advanced_panel.setVisible(False)
        outer.addWidget(self.advanced_panel)
        self.advanced_toggle.toggled.connect(self._toggle_advanced)

        actions = QHBoxLayout()
        actions.setSpacing(7)
        self.connect_button = QPushButton('▶  Смотреть')
        self.connect_button.clicked.connect(self.play_selected)
        self.web_button = QPushButton('Открыть в браузере')
        self.web_button.clicked.connect(self.open_web)
        self.shot_button = QPushButton('Снимок')
        self.shot_button.clicked.connect(self.save_snapshot)
        self.fullscreen_button = QPushButton('Полный экран')
        self.fullscreen_button.clicked.connect(self.toggle_fullscreen)
        for btn in (self.connect_button, self.web_button,
                    self.shot_button, self.fullscreen_button):
            actions.addWidget(btn)
        actions.addStretch()
        outer.addLayout(actions)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        left = QFrame()
        left.setObjectName('streamsPanel')
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(10, 11, 10, 10)
        left_layout.setSpacing(9)
        label = QLabel('Найденные потоки')
        label.setObjectName('sectionTitle')
        left_layout.addWidget(label)
        self.streams = QListWidget()
        self.streams.setFrameShape(QFrame.Shape.NoFrame)
        self.streams.itemDoubleClicked.connect(self.play_selected)
        left_layout.addWidget(self.streams, 1)
        splitter.addWidget(left)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        viewer_page = QWidget()
        video_layout = QVBoxLayout(viewer_page)
        video_layout.setContentsMargins(0, 6, 0, 0)
        video_layout.setSpacing(7)
        self.video_surface = QFrame()
        self.video_surface.setObjectName('videoSurface')
        self.video_surface.setMinimumSize(350, 220)
        self.video_surface.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        video_box = QVBoxLayout(self.video_surface)
        video_box.setContentsMargins(0, 0, 0, 0)
        self.image_label = QLabel('Изображение с камеры\n\nВведите IP и нажмите «Подключить»')
        self.image_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.image_label.setObjectName('videoPlaceholder')
        video_box.addWidget(self.image_label)
        video_layout.addWidget(self.video_surface, 1)
        self.playback_status = QLabel('Не подключено')
        self.playback_status.setObjectName('muted')
        video_layout.addWidget(self.playback_status)
        self.tabs.addTab(viewer_page, 'Видеопоток')

        # The web camera page now opens in the system default browser.
        # Do not embed QtWebEngine: avoids ActiveX confusion and profile lifetime warnings.

        self.log_output = QPlainTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setMaximumBlockCount(650)
        self.tabs.addTab(self.log_output, 'Диагностика')
        self._setup_subnet_tab()
        splitter.addWidget(self.tabs)
        self._setup_catalog_panel(splitter)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 4)
        splitter.setStretchFactor(2, 1)
        splitter.setSizes([230, 850, 285])
        outer.addWidget(splitter, 1)

    def _setup_subnet_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(10, 12, 10, 8)
        layout.setSpacing(10)
        title = QLabel('Поиск камер по подсети / VLAN')
        title.setObjectName('sectionTitle')
        layout.addWidget(title)
        note = QLabel('Адрес вида 192.168.1.0 без маски означает /24. Для других VLAN нужен разрешённый сетевой маршрут.')
        note.setWordWrap(True)
        note.setObjectName('muted')
        layout.addWidget(note)
        fields = QHBoxLayout()
        self.subnet_ip = QLineEdit()
        self.subnet_ip.setPlaceholderText('192.168.1.0')
        self.subnet_mask = QLineEdit()
        self.subnet_mask.setPlaceholderText('Маска (необязательно)')
        self.subnet_gateway = QLineEdit()
        self.subnet_gateway.setPlaceholderText('Шлюз (необязательно)')
        fields.addWidget(self.subnet_ip, 2)
        fields.addWidget(self.subnet_mask, 1)
        fields.addWidget(self.subnet_gateway, 1)
        layout.addLayout(fields)
        controls = QHBoxLayout()
        self.subnet_start = QPushButton('Найти в подсети')
        self.subnet_start.setObjectName('primary')
        self.subnet_start.clicked.connect(self.start_subnet_scan)
        controls.addWidget(self.subnet_start)
        self.subnet_stop = QPushButton('Остановить')
        self.subnet_stop.clicked.connect(self.stop_subnet_scan)
        controls.addWidget(self.subnet_stop)
        self.subnet_extended = QCheckBox('Расширенные порты')
        self.subnet_extended.setChecked(True)
        self.subnet_extended.setToolTip('Дополнительно 81, 88, 37777, 8443, 7447, 9000. Проверка медленнее.')
        controls.addWidget(self.subnet_extended)
        onvif_local = QPushButton('ONVIF в локальной сети')
        onvif_local.clicked.connect(self.discover_lan_ui)
        controls.addWidget(onvif_local)
        controls.addStretch()
        layout.addLayout(controls)
        self.subnet_progress = QProgressBar()
        self.subnet_progress.setRange(0, 100)
        self.subnet_progress.setValue(0)
        layout.addWidget(self.subnet_progress)
        self.subnet_status = QLabel('Проверяются стандартные порты камер. Неизвестные веб-устройства помечаются отдельно.')
        self.subnet_status.setWordWrap(True)
        self.subnet_status.setObjectName('muted')
        layout.addWidget(self.subnet_status)
        self.subnet_results = QTableWidget(0, 3)
        self.subnet_results.setHorizontalHeaderLabels(['IP-адрес', 'Открытые порты', 'Определение'])
        self.subnet_results.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.subnet_results.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.subnet_results.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.subnet_results.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.subnet_results.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.subnet_results.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.subnet_results.cellDoubleClicked.connect(lambda *_: self.connect_subnet_selection())
        layout.addWidget(self.subnet_results, 1)
        bottom = QHBoxLayout()
        connect = QPushButton('Подключить выбранную')
        connect.clicked.connect(self.connect_subnet_selection)
        bottom.addWidget(connect)
        save = QPushButton('Сохранить выбранную')
        save.clicked.connect(self.save_subnet_selection)
        bottom.addWidget(save)
        bottom.addStretch()
        layout.addLayout(bottom)
        self.tabs.addTab(page, 'Поиск подсети')

    def _setup_catalog_panel(self, splitter):
        right = QFrame()
        right.setObjectName('savedPanel')
        layout = QVBoxLayout(right)
        layout.setContentsMargins(10, 11, 10, 10)
        layout.setSpacing(8)
        label = QLabel('Сохранённые камеры')
        label.setObjectName('sectionTitle')
        layout.addWidget(label)
        self.saved_list = QListWidget()
        self.saved_list.itemDoubleClicked.connect(self.open_saved_camera)
        layout.addWidget(self.saved_list, 1)
        connect_saved = QPushButton('Подключить выбранную')
        connect_saved.clicked.connect(self.open_saved_camera)
        layout.addWidget(connect_saved)
        save = QPushButton('Сохранить текущую')
        save.clicked.connect(self.save_current_camera)
        layout.addWidget(save)
        row = QHBoxLayout()
        rename = QPushButton('Переименовать')
        rename.clicked.connect(self.rename_saved_camera)
        remove = QPushButton('Удалить')
        remove.clicked.connect(self.delete_saved_camera)
        row.addWidget(rename)
        row.addWidget(remove)
        layout.addLayout(row)
        forget = QPushButton('Забыть сохранённый пароль')
        forget.clicked.connect(self.forget_saved_password)
        layout.addWidget(forget)
        row = QHBoxLayout()
        import_btn = QPushButton('Импорт JSON')
        import_btn.clicked.connect(self.import_cameras)
        export_btn = QPushButton('Экспорт JSON')
        export_btn.clicked.connect(self.export_cameras)
        row.addWidget(import_btn)
        row.addWidget(export_btn)
        layout.addLayout(row)
        splitter.addWidget(right)
        self.refresh_saved_cameras()

    def refresh_saved_cameras(self):
        self.saved_list.clear()
        if not self.catalog:
            return
        for cam in self.catalog.sorted_cameras():
            label = f'{cam.name}\n{cam.host}'
            if cam.username:
                label += f' · {cam.username}'
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, cam.host)
            item.setToolTip('Двойной щелчок: подключить. Пароль не отображается.')
            self.saved_list.addItem(item)

    def _selected_saved_host(self):
        item = self.saved_list.currentItem()
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _selected_subnet_host(self):
        row = self.subnet_results.currentRow()
        if row < 0:
            QMessageBox.information(self, 'Выбор камеры', 'Выберите IP-адрес в таблице результатов.')
            return None
        return self.subnet_results.item(row, 0).text()

    def start_subnet_scan(self):
        if self.subnet_worker and self.subnet_worker.isRunning():
            self.stop_subnet_scan()
            return
        try:
            target = parse_target(self.subnet_ip.text(), self.subnet_mask.text(), self.subnet_gateway.text())
        except ValueError as exc:
            QMessageBox.warning(self, 'Адрес подсети', str(exc))
            return
        if target.count > 1024:
            reply = QMessageBox.question(self, 'Большая подсеть',
                f'Проверить {target.count} адресов? Это создаст сетевую нагрузку; '
                'выполняйте поиск только в согласованных подсетях.')
            if reply != QMessageBox.StandardButton.Yes:
                return
        self.subnet_results.setRowCount(0)
        self.subnet_progress.setMaximum(target.count)
        self.subnet_progress.setValue(0)
        self.subnet_status.setText(f'Проверка {target.network}: {target.count} адресов. '
            'Шлюз (если указан) не меняет маршруты Windows.')
        self.subnet_worker = SubnetScanWorker(target, self.subnet_extended.isChecked())
        self.subnet_worker.found_host.connect(self.add_subnet_result)
        self.subnet_worker.progress.connect(self.subnet_scan_progress)
        self.subnet_worker.problem.connect(lambda message: self.log('Подсеть: ' + message))
        self.subnet_worker.finished_scan.connect(self.subnet_scan_finished)
        self.subnet_start.setText('Поиск идёт...')
        self.subnet_start.setEnabled(False)
        self.subnet_worker.start()
        self.log('Начат поиск подсети ' + str(target.network))

    def stop_subnet_scan(self):
        if self.subnet_worker and self.subnet_worker.isRunning():
            self.subnet_worker.stop_flag.set()
            self.subnet_status.setText('Останавливаем поиск подсети...')

    def subnet_scan_progress(self, completed, total):
        self.subnet_progress.setValue(completed)
        self.subnet_status.setText(f'Проверено {completed} из {total} • найдено сетевых кандидатов: '
                                   f'{self.subnet_results.rowCount()}')

    def add_subnet_result(self, device):
        row = self.subnet_results.rowCount()
        self.subnet_results.insertRow(row)
        self.subnet_results.setItem(row, 0, QTableWidgetItem(device.ip))
        self.subnet_results.setItem(row, 1, QTableWidgetItem(', '.join(map(str, device.ports))))
        cls = {'confirmed_rtsp': 'RTSP подтверждён', 'possible_camera': 'Признаки камеры',
               'web_device': 'Сетевое устройство (не проверено)'}
        self.subnet_results.setItem(row, 2, QTableWidgetItem(f'{cls.get(device.kind, "Устройство")}: {device.hint}'))
        if row == 0:
            self.subnet_results.selectRow(0)

    def subnet_scan_finished(self, done, found):
        self.subnet_start.setEnabled(True)
        self.subnet_start.setText('Найти в подсети')
        stopped = bool(self.subnet_worker and self.subnet_worker.stop_flag.is_set())
        status = 'Поиск остановлен' if stopped else 'Поиск завершён'
        self.subnet_status.setText(f'{status}: проверено {done}; кандидатов: {found}. '
            'Не все найденные HTTP-устройства являются камерами.')
        self.log(self.subnet_status.text())

    def connect_subnet_selection(self):
        host = self._selected_subnet_host()
        if host:
            self.manual_edit.clear()
            self.host_edit.setText(host)
            self.tabs.setCurrentIndex(0)
            self.start_scan()

    def save_subnet_selection(self):
        host = self._selected_subnet_host()
        if host:
            self._save_camera_host(host)

    def _save_camera_host(self, host):
        if not self.catalog:
            QMessageBox.warning(self, 'Каталог недоступен', self.catalog_error)
            return
        try:
            ip = normalize_host(host)
            existing = self.catalog.get(ip)
        except ValueError as exc:
            QMessageBox.warning(self, 'IP камеры', str(exc))
            return
        name, ok = QInputDialog.getText(self, 'Сохранить камеру', 'Название камеры:',
                                        text=existing.name if existing else ip)
        if not ok:
            return
        try:
            # Saving a camera does not silently persist an unapproved login.
            # Credentials are written only via the dialog's explicit checkbox.
            self.catalog.upsert(ip, name=name)
            self.refresh_saved_cameras()
            self.log('В каталог добавлена камера: ' + ip)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, 'Ошибка каталога', str(exc))

    def save_current_camera(self):
        try:
            host, _, _, _ = self._camera_config()
        except ValueError as exc:
            QMessageBox.warning(self, 'IP камеры', str(exc))
            return
        self._save_camera_host(host)

    def open_saved_camera(self, _item=None):
        host = self._selected_saved_host()
        if not host:
            return
        self.manual_edit.clear()
        self.host_edit.setText(host)
        rec = self.catalog.get(host)
        self.http_port_edit.setText(str(rec.web_port))
        self.rtsp_port_edit.setText(str(rec.rtsp_port))
        self.tabs.setCurrentIndex(0)
        self.start_scan()

    def rename_saved_camera(self):
        host = self._selected_saved_host()
        if host:
            self._save_camera_host(host)

    def delete_saved_camera(self):
        host = self._selected_saved_host()
        if not host:
            return
        if QMessageBox.question(self, 'Удалить запись', f'Удалить {host} из списка камер?') != QMessageBox.StandardButton.Yes:
            return
        try:
            self.catalog.delete(host)
            if self._credentials_host == host:
                self.camera_username = ''
                self.camera_password = ''
                self.credentials_confirmed = False
                self.auth_status.setText('Без учётных данных')
            self.refresh_saved_cameras()
        except OSError as exc:
            QMessageBox.warning(self, 'Ошибка удаления', str(exc))

    def forget_saved_password(self):
        host = self._selected_saved_host()
        if not host:
            return
        rec = self.catalog.get(host)
        if not rec:
            return
        rec.secret = ''
        try:
            self.catalog.save()
        except OSError as exc:
            QMessageBox.warning(self, 'Не удалось сохранить изменения', str(exc))
            return
        if self._credentials_host == host:
            self.camera_password = ''
            self.credentials_confirmed = False
        self.log(f'Сохранённый пароль для {host} удалён из каталога.')

    def export_cameras(self):
        if not self.catalog:
            return
        path, _ = QFileDialog.getSaveFileName(self, 'Экспорт списка камер', 'ip_cameras.json', 'JSON (*.json)')
        if not path:
            return
        choice = QMessageBox.question(self, 'Экспорт JSON',
            'Экспортировать также сохранённые пароли?\n'
            '«Нет» — только названия, IP, логины и порты.\n'
            '«Да» — пароли будут зашифрованы отдельной парольной фразой.',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.No)
        if choice == QMessageBox.StandardButton.Cancel:
            return
        include_passwords = choice == QMessageBox.StandardButton.Yes
        passphrase = ''
        if include_passwords:
            passphrase, ok = QInputDialog.getText(self, 'Шифрование JSON',
                'Придумайте парольную фразу (от 12 символов):', QLineEdit.EchoMode.Password)
            if not ok:
                return
            if len(passphrase) < 12:
                QMessageBox.warning(self, 'Слабый пароль', 'Используйте не менее 12 символов.')
                return
            repeat, ok = QInputDialog.getText(self, 'Проверка пароля',
                'Повторите парольную фразу:', QLineEdit.EchoMode.Password)
            if not ok or repeat != passphrase:
                QMessageBox.warning(self, 'Не совпадает', 'Парольная фраза не подтверждена.')
                return
        try:
            count = self.catalog.export_to(Path(path), include_passwords, passphrase)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, 'Ошибка экспорта', str(exc))
            return
        QMessageBox.information(self, 'Экспорт выполнен',
            f'Экспортировано камер: {count}. ' +
            ('Пароли зашифрованы AES-256-GCM.' if include_passwords else 'Пароли НЕ включены.'))

    def import_cameras(self):
        if not self.catalog:
            return
        path, _ = QFileDialog.getOpenFileName(self, 'Импорт списка камер', '', 'JSON (*.json)')
        if not path:
            return
        try:
            _, _, protected = self.catalog.preview_import(Path(path))
            passphrase = ''
            if protected:
                passphrase, ok = QInputDialog.getText(self, 'Импорт защищённого JSON',
                    'Введите парольную фразу от экспортированного файла:', QLineEdit.EchoMode.Password)
                if not ok:
                    return
            added, skipped = self.catalog.import_from(Path(path), passphrase)
            self.refresh_saved_cameras()
        except (OSError, ValueError, RuntimeError) as exc:
            QMessageBox.warning(self, 'Ошибка импорта', str(exc))
            return
        QMessageBox.information(self, 'Импорт завершён',
            f'Добавлено новых камер: {added}\nПропущено существующих IP: {skipped}\n'
            'Существующие записи и пароли не изменялись.')
        self.log(f'Импорт JSON: добавлено {added}, пропущено {skipped}.')

    def _toggle_advanced(self, visible):
        self.advanced_panel.setVisible(visible)
        self.advanced_toggle.setText(('▾' if visible else '▸') + '  Дополнительные параметры')

    def _apply_theme(self, *_):
        light = self.theme_check.isChecked()
        if light:
            bg, panel, field, line = '#f4f7fb', '#ffffff', '#f8fafd', '#dce4ee'
            fg, secondary, accent, hovered = '#17283d', '#65758b', '#1769da', '#edf4fd'
        else:
            bg, panel, field, line = '#0f1723', '#172231', '#111b29', '#293a50'
            fg, secondary, accent, hovered = '#e8f0fb', '#99abc1', '#348af2', '#22344a'
        self.setStyleSheet(f"""
            QMainWindow, QWidget {{ background: {bg}; color: {fg}; font-family: 'Segoe UI'; font-size: 12px; }}
            QFrame#connectionCard, QFrame#advancedPanel, QFrame#streamsPanel, QFrame#savedPanel {{
                background: {panel}; border: 1px solid {line}; border-radius: 15px;
            }}
            QLineEdit, QComboBox, QListWidget, QPlainTextEdit, QTableWidget {{
                background: {field}; color: {fg}; border: 1px solid {line};
                border-radius: 10px; padding: 9px; selection-background-color: {accent};
            }}
            QLineEdit:focus, QComboBox:focus {{ border: 1px solid {accent}; }}
            QListWidget {{ background: {panel}; border: none; outline: none; }}
            QTableWidget {{ gridline-color: {line}; outline: none; }}
            QHeaderView::section {{ background: {panel}; color: {fg}; padding: 9px; border: 0; border-bottom: 1px solid {line}; }}
            QProgressBar {{ background: {field}; border: 1px solid {line}; border-radius: 8px; text-align: center; }}
            QProgressBar::chunk {{ background: {accent}; border-radius: 7px; }}
            QListWidget::item {{ padding: 10px 8px; margin: 2px; border-radius: 8px; }}
            QListWidget::item:hover {{ background: {hovered}; }}
            QListWidget::item:selected {{ background: {accent}; color: white; }}
            QComboBox::drop-down {{ border: 0; width: 24px; }}
            QComboBox QAbstractItemView {{ background: {panel}; border: 1px solid {line}; selection-background-color: {accent}; }}
            QPushButton {{
                background: {panel}; color: {fg}; border: 1px solid {line};
                border-radius: 10px; padding: 9px 14px; font-weight: 600;
            }}
            QPushButton:hover {{ background: {hovered}; border: 1px solid {accent}; }}
            QPushButton:pressed {{ background: {line}; }}
            QPushButton#primary {{ background: {accent}; color: white; border: 1px solid {accent}; }}
            QPushButton#primary:hover {{ background: #2676d2; }}
            QPushButton:disabled {{ color: {secondary}; }}
            QToolButton#advancedToggle {{ color: {secondary}; background: transparent; border: 0; padding: 5px 2px; text-align: left; }}
            QToolButton#advancedToggle:hover {{ color: {accent}; }}
            QLabel#heading {{ color: {fg}; }}
            QLabel#sectionTitle {{ font-weight: 600; font-size: 13px; }}
            QLabel#muted {{ color: {secondary}; font-size: 11px; }}
            QLabel#statusLine {{ color: {secondary}; padding-left: 2px; }}
            QLabel#videoPlaceholder {{ background: #060c14; color: #7f91a9; font-size: 14px; }}
            QFrame#videoSurface {{ background: #060c14; border: 1px solid {line}; border-radius: 12px; }}
            QTabWidget::pane {{ border: 0; background: {bg}; }}
            QTabBar::tab {{ background: transparent; color: {secondary}; padding: 10px 16px;
                           margin-right: 4px; border-bottom: 2px solid transparent; }}
            QTabBar::tab:selected {{ color: {accent}; border-bottom: 2px solid {accent}; }}
            QTabBar::tab:hover {{ color: {fg}; }}
            QSplitter::handle {{ background: {bg}; width: 7px; }}
            QCheckBox {{ spacing: 8px; }}
        """)
        self.video_surface.setStyleSheet('background-color: #060c14; border-radius: 12px;')
        self.image_label.setStyleSheet('background-color: #060c14; color: #7f91a9; border-radius: 12px;')

    def log(self, message):
        # Do not reveal URL credentials in diagnostic messages.
        message = re.sub(r'(rtsp|rtsps|https?)://[^\s/@]+:[^\s/@]+@', r'\1://***@', message)
        self.log_output.appendPlainText(datetime.now().strftime('%H:%M:%S') + '  ' + message)

    def _camera_config(self):
        host, scheme, parsed_port = parse_camera_host(self.host_edit.text())
        # An explicit 'https://camera' selects HTTPS; plain host selects HTTP.
        http_port_text = self.http_port_edit.text().strip()
        rtsp_port_text = self.rtsp_port_edit.text().strip()
        http_port = int(http_port_text) if http_port_text else 0
        if not http_port or (http_port == 80 and (parsed_port or scheme == 'https')):
            http_port = parsed_port or (443 if scheme == 'https' else 80)
        rtsp_port = int(rtsp_port_text) if rtsp_port_text else 554
        if not 1 <= http_port <= 65535 or not 1 <= rtsp_port <= 65535:
            raise ValueError('Порты должны быть от 1 до 65535.')
        return host, scheme if scheme in ('http', 'https') else 'http', http_port, rtsp_port

    def _sync_credentials_for_host(self, host):
        """Use credentials for this exact IP only, if user saved them."""
        host = host.lower().strip()
        if host == self._credentials_host:
            return
        self._credentials_host = host
        self.camera_username = ''
        self.camera_password = ''
        self.credentials_confirmed = False
        self.auth_status.setText('Без учётных данных')
        if self.catalog:
            try:
                user, password = self.catalog.credentials(host)
                self.camera_username = user
                self.camera_password = password or ''
                self.credentials_confirmed = password is not None
                if user:
                    self.auth_status.setText('Сохранённый пользователь: ' + user)
            except (ValueError, OSError, RuntimeError) as exc:
                self.log('Невозможно прочитать сохранённый пароль: ' + type(exc).__name__)

    def _credential_signature(self, host):
        # Only a per-process fingerprint, no password written to logs or disk.
        import hashlib
        value = (self.camera_username + '\0' + self.camera_password).encode('utf-8')
        return (host, hashlib.sha256(value).digest())

    def _ensure_credentials(self, force=False):
        if self.credentials_confirmed and not force:
            return True
        dlg = CredentialsDialog(self.camera_username, self.camera_password, self)
        saved = None
        # The dialog can open before any IP was entered. Never query the
        # persistent camera catalogue with a missing camera address.
        if self.catalog and self._credentials_host:
            try:
                saved = self.catalog.get(self._credentials_host)
            except (ValueError, TypeError):
                pass
        if saved and saved.secret:
            dlg.remember.setChecked(True)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return False
        self.camera_username = dlg.login.text().strip()
        self.camera_password = dlg.password.text()
        self.credentials_confirmed = True
        # Never reset the blacklist by simply reopening the dialog.
        # A different login/password has a different in-memory signature.
        # Reusing the same rejected pair still requires ending the session.
        self.auth_status.setText('Пользователь: ' + self.camera_username if self.camera_username else
                                 'Без авторизации')
        if dlg.remember.isChecked():
            if not self._credentials_host:
                QMessageBox.information(self, 'Адрес камеры не задан',
                    'Чтобы сохранить логин и пароль для камеры, сначала укажите её IP-адрес.')
            elif not self.catalog:
                QMessageBox.warning(self, 'Каталог недоступен', self.catalog_error)
            else:
                try:
                    self.catalog.upsert(self._credentials_host,
                        username=self.camera_username, password=self.camera_password, store_password=True)
                    self.refresh_saved_cameras()
                    self.log('Учётные данные сохранены с защитой Windows DPAPI.')
                except (OSError, ValueError, RuntimeError) as exc:
                    QMessageBox.warning(self, 'Не удалось сохранить пароль', str(exc))
        elif saved and saved.secret:
            # Unchecking the formerly enabled remember box forgets old credentials.
            saved.secret = ''
            saved.username = ''
            try:
                self.catalog.save()
                self.refresh_saved_cameras()
                self.log('Сохранённые учётные данные камеры очищены.')
            except OSError as exc:
                QMessageBox.warning(self, 'Ошибка каталога', str(exc))
        return True

    def _manual_credentials(self):
        """Open credentials for a known camera, never for a null catalogue key."""
        try:
            manual_host = urlsplit(self.manual_edit.text().strip()).hostname if self.manual_edit.text().strip() else None
        except ValueError:
            manual_host = None
        if manual_host:
            self._sync_credentials_for_host(manual_host)
        else:
            try:
                host, _, _, _ = self._camera_config()
            except ValueError:
                QMessageBox.information(
                    self, 'Укажите IP камеры',
                    'Сначала введите IP-адрес камеры, затем нажмите «Изменить логин / пароль».')
                self.host_edit.setFocus()
                return
            self._sync_credentials_for_host(host)
        self._ensure_credentials(force=True)

    def discover_lan_ui(self):
        dialog = LanDiscoveryDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted and dialog.chosen_host:
            self.host_edit.setText(dialog.chosen_host)
            self.log('Выбрана камера в сети: ' + dialog.chosen_host)
            self.start_scan()

    def _stop_scan(self):
        if self.scan_worker is not None and self.scan_worker.isRunning():
            self.scan_worker.cancelled = True
            self.scan_worker.stop_flag.set()
            self.log('Запрошена остановка поиска.')

    def stop_all(self):
        self._stop_scan()
        self.stop_playback()
        self.scan_status.setText('Поиск и просмотр остановлены.')

    def _scan_info(self, generation, message):
        if generation != self._scan_generation:
            return
        self.log(message)
        if ('проверка' in message.lower() or 'поиск:' in message.lower() or
                message.startswith('ONVIF:')):
            self.scan_status.setText(message)

    def start_scan(self, retry=False):
        if self.scan_worker and self.scan_worker.isRunning():
            self._stop_scan()
            self.scan_status.setText('Останавливаем предыдущий поиск...')
            return
        if not retry:
            self._scan_auth_retry = False
            self._play_auth_attempted = False
        # Explicit manual URLs can work with no IP filled in.
        if self.manual_edit.text().strip():
            self.play_selected()
            return
        try:
            host, scheme, http_port, rtsp_port = self._camera_config()
        except ValueError as exc:
            QMessageBox.warning(self, 'Некорректный адрес', str(exc))
            return
        self._sync_credentials_for_host(host)
        if self.camera_username and self._credential_signature(host) in self._rejected_credentials:
            self.scan_status.setText('Эта пара логин/пароль уже отклонена. Автоматический повтор отключён.')
            QMessageBox.warning(self, 'Защита от блокировки Hikvision',
                'Камера уже отклонила эти учётные данные в текущем сеансе. '
                'Автоповтор отключён. Проверьте, не заблокирована ли учётная запись, '
                'и при необходимости измените данные через «Дополнительные параметры».')
            return
        self._scan_generation += 1
        self.streams.clear()
        if not self.stop_playback():
            self.scan_status.setText('Предыдущий видеопоток ещё останавливается. Повторите подключение.')
            return
        preferred = self.brand_selector.currentText() if self.brand_selector.currentIndex() else 'Автоматически'
        self.scan_worker = ScanWorker(host, scheme, http_port, rtsp_port,
                                      self.camera_username, self.camera_password,
                                      not self.tls_check.isChecked(), preferred,
                                      self.extended_check.isChecked(), stop_on_auth=True,
                                      generation=self._scan_generation)
        self.scan_worker.detected.connect(self.add_found)
        self.scan_worker.info.connect(self._scan_info)
        self.scan_worker.finished_scan.connect(self.scan_done)
        self.scan_button.setText('Остановить поиск')
        self.scan_status.setText('Ищем потоки RTSP, ONVIF, HTTP и JPEG...')
        self.scan_worker.start()
        self.log('Начат поиск по адресу ' + host + (' (с авторизацией)' if retry else ''))

    def add_found(self, generation, candidate):
        if generation != self._scan_generation:
            return
        item = QListWidgetItem(f'{candidate.source}\n{display_url(candidate.url)}')
        item.setData(Qt.ItemDataRole.UserRole, candidate)
        item.setToolTip('Двойной щелчок для просмотра')
        self.streams.addItem(item)
        if self.streams.count() == 1:
            self.streams.setCurrentItem(item)
            # Playback starts only after search finishes to prevent a second
            # concurrent login while probes are still running.
        self.scan_status.setText(f'Найдено: {self.streams.count()}')
        self.log('Найден ' + candidate.kind.upper() + ': ' + display_url(candidate.url))
        if candidate.auth_algorithm.startswith('SHA-256'):
            self.log('RTSP SHA-256 подтверждён: для видео будет использован локальный Digest-адаптер.')

    def scan_done(self, generation, count, auth_needed, auth_rejected=False, onvif_auth_rejected=False):
        if generation != self._scan_generation:
            return
        self.scan_button.setText('Подключить')
        if self.scan_worker and self.scan_worker.cancelled:
            self.scan_status.setText('Поиск остановлен.')
            return
        host = self._credentials_host
        if auth_needed and not count and self.camera_username and host:
            if not auth_rejected and onvif_auth_rejected:
                self.log('ONVIF отклонил доступ: RTSP-пароль не считается неверным. '
                         'У Hikvision ONVIF может требовать отдельную учётную запись.')
                self.scan_status.setText('ONVIF отклонил доступ. Проверьте, включён ли ONVIF, '
                                         'и права отдельного ONVIF-пользователя.')
                return
            if not auth_rejected:
                self.scan_status.setText('Схема авторизации не поддерживается или доступ ограничен; '
                                         'пароль не признан неверным.')
                self.log('Остановка без блокировки пароля: камера не приняла протокол или схему доступа.')
                return
            self._rejected_credentials.add(self._credential_signature(host))
            self.log('Доступ отклонён: дальнейшие запросы с этими данными запрещены до ручной правки.')
            self.scan_status.setText('Авторизация отклонена. Автоповтор отключён для защиты от блокировки.')
            return
        if auth_needed and not count and not self._scan_auth_retry:
            self.scan_status.setText('Камера требует авторизацию.')
            self.log('Получен запрос авторизации. Ожидаем логин и пароль.')
            self._scan_auth_retry = True
            if self.scan_worker:
                self.scan_worker.wait(2000)
            if self._ensure_credentials(force=True):
                self.start_scan(retry=True)
            else:
                self.scan_status.setText('Авторизация отменена.')
            return
        if count:
            self.scan_status.setText(f'Найдено потоков: {count}. Можно выбрать поток слева.')
            if self.mode is None and self.streams.currentItem():
                candidate = self.streams.currentItem().data(Qt.ItemDataRole.UserRole)
                self.open_stream(candidate)
        elif auth_needed:
            self.scan_status.setText('Авторизация требуется. Укажите учётные данные вручную.')
        else:
            self.scan_status.setText('Поток не найден. Проверьте URL, порты или производителя.')
        self.log(f'Поиск завершён. Найдено: {count}.')

    def play_selected(self, _item=None):
        manual = self.manual_edit.text().strip()
        if manual:
            try:
                parsed = urlsplit(manual)
                valid = parsed.scheme.lower() in ('rtsp', 'rtsps', 'http', 'https', 'rtmp', 'rtmps', 'mms') and bool(parsed.hostname)
                _ = parsed.port
            except ValueError:
                valid = False
            if not valid:
                QMessageBox.warning(self, 'Некорректный URL', 'Укажите полный rtsp:// или http(s):// адрес с правильным портом.')
                return
            candidate = Candidate(manual, 'jpeg' if self.jpeg_check.isChecked() else 'video', 'Вручную')
        elif self.streams.currentItem():
            candidate = self.streams.currentItem().data(Qt.ItemDataRole.UserRole)
        else:
            self.start_scan()
            return
        # The source URL is authoritative: manual URLs may target another camera.
        host = urlsplit(candidate.url).hostname
        if host:
            self._sync_credentials_for_host(host)
        if host and self.camera_username and self._credential_signature(host) in self._rejected_credentials:
            QMessageBox.warning(self, 'Защита от блокировки',
                'Эти учётные данные уже были отклонены. Повторите попытку только после проверки камеры и изменения логина/пароля.')
            return
        self._play_auth_attempted = False
        self.open_stream(candidate)

    def _stop_snapshot(self):
        if self.snapshot_worker:
            worker = self.snapshot_worker
            worker.stop_flag.set()
            worker.wait(3800)
            self.snapshot_worker = None

    def stop_playback(self):
        # Prevent overlapping RTSP logins while the old decoder is still alive.
        self.video_generation += 1
        if self.video_worker is not None:
            self.video_worker.stop()
            self.video_worker.join(timeout=2.0) if self.video_worker.is_alive() else None
            if self.video_worker.is_alive():
                self.log('Декодер завершает сетевое соединение; новое подключение пока запрещено.')
                return False
            self.video_worker = None
        self._stop_snapshot()
        self.mode = None
        self.current_url = None
        self.snapshot_pixmap = None
        self.image_label.setPixmap(QPixmap())
        self.image_label.setText('Изображение с камеры\n\nОстановлено')
        self.playback_status.setText('Остановлено')
        self.log('Просмотр остановлен.')
        return True

    def open_stream(self, candidate):
        if not self.stop_playback():
            self.playback_status.setText('Предыдущее соединение ещё закрывается. Попробуйте позже.')
            return
        self._active_candidate = candidate
        url = candidate.url.strip()
        username, password = self.camera_username, self.camera_password
        if urlsplit(url).username:
            self.log('В URL содержится логин. Используйте отдельные поля авторизации.')
            url = public_url(url)
        self.current_url = url
        self.tabs.setCurrentIndex(0)
        self.image_label.setText('Подключаемся к камере...')
        if candidate.kind == 'jpeg':
            self.mode = 'jpeg'
            self.snapshot_worker = SnapshotWorker(url, username, password, not self.tls_check.isChecked())
            self.snapshot_worker.frame.connect(
                lambda data, gen=self.video_generation: self.update_snapshot(data, gen))
            self.snapshot_worker.problem.connect(
                lambda msg, gen=self.video_generation: self.snapshot_problem(msg, gen))
            self.snapshot_worker.start()
            self.playback_status.setText('JPEG: обновление 1 раз в секунду')
        else:
            self.mode = 'video'
            generation = self.video_generation
            self.video_worker = VideoWorker(
                url, username, password,
                ('tcp', 'udp', 'http')[self.transport.currentIndex()],
                not self.tls_check.isChecked(),
                on_frame=lambda data, w, h, stride: self.video_bus.frame.emit(generation, data, w, h, stride),
                on_status=lambda message: self.video_bus.status.emit(generation, message),
                on_error=lambda message: self.video_bus.error.emit(generation, message),
                auth_algorithm=candidate.auth_algorithm,
            )
            self.video_worker.start()
            self.playback_status.setText('Подключение...')
        self.log('Открыт: ' + display_url(url))

    def _video_frame(self, generation, data, width, height, stride):
        if self.mode != 'video' or generation != self.video_generation:
            return
        image = QImage(data, width, height, stride, QImage.Format.Format_RGB888).copy()
        if image.isNull():
            return
        self.snapshot_pixmap = QPixmap.fromImage(image)
        self._fit_snapshot()

    def _video_status(self, generation, message):
        if self.mode == 'video' and generation == self.video_generation:
            self.playback_status.setText(message)

    @staticmethod
    def _looks_like_auth_error(message):
        msg = message.lower()
        return any(token in msg for token in ('401', 'unauthorized', 'authentication failed',
                                               'authorization failed', 'access denied', '403', 'forbidden'))

    def _request_media_credentials(self, message):
        if self._play_auth_attempted or not self._active_candidate:
            return False
        if not self._looks_like_auth_error(message):
            return False
        self._play_auth_attempted = True
        self.log('Видеопоток отклонил авторизацию; автоматические повторы запрещены.')
        candidate = self._active_candidate
        host = urlsplit(candidate.url).hostname
        if host and self.camera_username:
            self._rejected_credentials.add(self._credential_signature(host))
            self.playback_status.setText('Авторизация отклонена — автоматические повторы отключены.')
            return True
        # Prompt once only for a truly anonymous connection. The user must
        # explicitly enter credentials before the single authenticated attempt.
        if self._ensure_credentials(force=True):
            self.open_stream(candidate)
        else:
            self.stop_playback()
            self.playback_status.setText('Авторизация отменена')
        return True

    def _video_error(self, generation, message):
        if self.mode == 'video' and generation == self.video_generation:
            if self._request_media_credentials(message):
                return
            self.playback_status.setText('Ошибка потока; переподключение...')
            self.log('FFmpeg: ' + message)

    def update_snapshot(self, data, generation=None):
        if generation is not None and generation != self.video_generation:
            return
        if self.mode != 'jpeg':
            return
        image = QImage.fromData(data)
        if image.isNull():
            self.log('Некорректное JPEG/PNG изображение')
            return
        self.snapshot_pixmap = QPixmap.fromImage(image)
        self._fit_snapshot()
        self.playback_status.setText(f'JPEG: {image.width()}×{image.height()} • обновление раз в секунду')

    def _fit_snapshot(self):
        if self.mode in ('jpeg', 'video') and self.snapshot_pixmap:
            size = self.image_label.size()
            if size.width() > 0 and size.height() > 0:
                self.image_label.setPixmap(self.snapshot_pixmap.scaled(
                    size, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, 'image_label'):
            self._fit_snapshot()

    def snapshot_problem(self, message, generation=None):
        if generation is not None and generation != self.video_generation:
            return
        if self.mode != 'jpeg':
            return
        if self._request_media_credentials(message):
            return
        self.log('JPEG: ' + message)
        self.playback_status.setText('JPEG: ошибка загрузки (см. диагностику)')

    def open_web(self):
        try:
            host, scheme, http_port, _ = self._camera_config()
        except ValueError as exc:
            QMessageBox.warning(self, 'Ошибка адреса', str(exc))
            return
        url = f'{scheme}://{host if ":" not in host else "["+host+"]"}:{http_port}/'
        if not QDesktopServices.openUrl(QUrl(url)):
            QMessageBox.warning(self, 'Браузер', 'Не удалось открыть системный браузер.')
        else:
            self.log('Внешний браузер: ' + url)

    def save_snapshot(self):
        if self.mode not in ('jpeg', 'video'):
            QMessageBox.information(self, 'Нет картинки', 'Сначала подключитесь к камере.')
            return
        host = 'camera'
        try:
            host = urlsplit(self.current_url).hostname or 'camera'
        except Exception:
            pass
        safe_host = re.sub(r'[^A-Za-z0-9._-]', '_', host)
        suggested = f'{safe_host}_{datetime.now():%Y%m%d_%H%M%S}.png'
        path, _ = QFileDialog.getSaveFileName(self, 'Сохранить кадр', suggested, 'PNG (*.png)')
        if not path:
            return
        if self.mode in ('jpeg', 'video') and self.snapshot_pixmap:
            success = self.snapshot_pixmap.save(path, 'PNG')
        else:
            success = False
        if success:
            self.log('Снимок сохранён: ' + path)
        else:
            QMessageBox.warning(self, 'Ошибка снимка', 'Не удалось сохранить кадр.')

    def toggle_fullscreen(self):
        if self.isFullScreen():
            self.showNormal()
            self.fullscreen_button.setText('Полный экран')
        else:
            self.showFullScreen()
            self.fullscreen_button.setText('Выход из полного экрана')

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Escape and self.isFullScreen():
            self.toggle_fullscreen()
        else:
            super().keyPressEvent(event)

    def closeEvent(self, event):
        if self.subnet_worker and self.subnet_worker.isRunning():
            self.subnet_worker.stop_flag.set()
            if not self.subnet_worker.wait(4500):
                event.ignore()
                self.subnet_status.setText('Останавливаем сетевой поиск, повторите закрытие окна.')
                return
        if self.scan_worker and self.scan_worker.isRunning():
            self.scan_worker.stop_flag.set()
            # Avoid deleting a running QThread; allow UI to close after worker ends.
            if not self.scan_worker.wait(3000):
                event.ignore()
                self.scan_status.setText('Дожидаемся завершения сетевых запросов. Закройте окно повторно.')
                return
        self.video_generation += 1
        if self.video_worker:
            self.video_worker.stop()
            self.video_worker.join(timeout=4.5)
            self.video_worker = None
        self._stop_snapshot()
        super().closeEvent(event)


def main():
    os.environ.setdefault('QT_ENABLE_HIGHDPI_SCALING', '1')
    # A stable AppUserModelID helps Windows show our icon in the taskbar.
    if sys.platform == 'win32':
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                'UniversalIPCameraViewer.CameraViewer')
        except (AttributeError, OSError):
            pass
    app = QApplication(sys.argv)
    app.setApplicationName('Universal IP Camera Viewer')
    app.setWindowIcon(QIcon(str(application_icon_path())))
    app.setStyle('Fusion')
    window = MainWindow()
    window.show()
    return app.exec()
