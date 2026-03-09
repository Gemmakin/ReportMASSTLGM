import sys
import asyncio
import random
import os
import threading
from PyQt6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout,
                             QLineEdit, QPushButton, QTextEdit, QLabel, QGroupBox,
                             QCheckBox, QSpinBox, QTabWidget, QFrame, QRadioButton,
                             QMessageBox, QInputDialog, QProgressBar, QScrollArea,
                             QGridLayout)
from PyQt6.QtGui import QColor, QFont, QTextCursor
from PyQt6.QtCore import Qt, QTimer, QThread, pyqtSignal

# Importations Telethon
from telethon import TelegramClient, functions
from telethon.tl.functions.messages import ReportRequest
from telethon.tl.types import (InputReportReasonSpam, InputReportReasonPornography,
                               InputReportReasonViolence, InputReportReasonChildAbuse,
                               InputReportReasonOther, InputReportReasonFake)
from telethon.errors.rpcerrorlist import FloodWaitError, SessionPasswordNeededError, PhoneNumberBannedError

# --- Gestionnaire d'event loop global ---
class AsyncHelper:
    _loop = None
    _thread = None
    
    @classmethod
    def get_loop(cls):
        if cls._loop is None:
            cls._loop = asyncio.new_event_loop()
            cls._thread = threading.Thread(target=cls._run_loop, daemon=True)
            cls._thread.start()
        return cls._loop
    
    @classmethod
    def _run_loop(cls):
        asyncio.set_event_loop(cls._loop)
        cls._loop.run_forever()
    
    @classmethod
    def run_coro(cls, coro):
        future = asyncio.run_coroutine_threadsafe(coro, cls.get_loop())
        return future.result()

# --- Classe pour l'authentification des comptes ---
class AccountAuthWorker(QThread):
    auth_log = pyqtSignal(str)
    auth_finished = pyqtSignal(bool, str)
    
    def __init__(self, api_id, api_hash, phone, proxy=None):
        super().__init__()
        self.api_id = api_id
        self.api_hash = api_hash
        self.phone = phone
        self.proxy = proxy
        self.client = None
        self.auth_code = None
        self.auth_password = None
        self.running = True
        
    def set_auth_code(self, code):
        self.auth_code = code
        
    def set_auth_password(self, password):
        self.auth_password = password
        
    def stop(self):
        self.running = False
        if self.client:
            try:
                AsyncHelper.run_coro(self.client.disconnect())
            except:
                pass
    
    def run(self):
        # Créer une nouvelle boucle pour ce thread
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        try:
            # Configuration du proxy
            proxy_config = None
            if self.proxy and self.proxy != "Aucun":
                try:
                    if "://" in self.proxy:
                        scheme, addr_port = self.proxy.split('://', 1)
                    else:
                        scheme = 'socks5'
                        addr_port = self.proxy
                        
                    parts = addr_port.split(':')
                    if '@' in parts[0]:
                        auth_parts = parts[0].split('@')
                        user_pass = auth_parts[0]
                        ip_port_parts = auth_parts[1].split(':')
                        user, password = user_pass.split(':', 1)
                        ip = ip_port_parts[0]
                        port = int(ip_port_parts[1]) if len(ip_port_parts) > 1 else 1080
                        proxy_config = (scheme, ip, port, True, user, password)
                    elif len(parts) == 2:
                        ip, port = parts[0], int(parts[1])
                        proxy_config = (scheme, ip, port)
                except Exception as e:
                    self.auth_log.emit(f"[{self.phone}] Erreur proxy: {e}")
                    
            os.makedirs('sessions', exist_ok=True)
            session_name = f'sessions/{self.phone}'
            
            self.client = TelegramClient(session_name, self.api_id, self.api_hash, proxy=proxy_config)
            
            async def auth_async():
                try:
                    self.auth_log.emit(f"[{self.phone}] Connexion...")
                    await self.client.connect()
                    
                    if not await self.client.is_user_authorized():
                        self.auth_log.emit(f"[{self.phone}] Envoi du code...")
                        await self.client.send_code_request(self.phone)
                        
                        # Attendre le code
                        while self.auth_code is None and self.running:
                            await asyncio.sleep(0.1)
                            
                        if not self.running:
                            return False
                            
                        try:
                            await self.client.sign_in(self.phone, self.auth_code)
                            self.auth_log.emit(f"[{self.phone}] ✅ Connecté!")
                            return True
                            
                        except SessionPasswordNeededError:
                            self.auth_log.emit(f"[{self.phone}] Mot de passe 2FA requis")
                            
                            while self.auth_password is None and self.running:
                                await asyncio.sleep(0.1)
                                
                            if not self.running:
                                return False
                                
                            try:
                                await self.client.sign_in(password=self.auth_password)
                                self.auth_log.emit(f"[{self.phone}] ✅ Connecté (2FA)!")
                                return True
                            except Exception as e:
                                self.auth_log.emit(f"[{self.phone}] ❌ Erreur 2FA: {e}")
                                return False
                                
                        except Exception as e:
                            self.auth_log.emit(f"[{self.phone}] ❌ Erreur: {e}")
                            return False
                    else:
                        self.auth_log.emit(f"[{self.phone}] ✅ Déjà authentifié!")
                        return True
                        
                except PhoneNumberBannedError:
                    self.auth_log.emit(f"[{self.phone}] ❌ Numéro banni!")
                    return False
                except Exception as e:
                    self.auth_log.emit(f"[{self.phone}] ❌ Erreur: {e}")
                    return False
                finally:
                    if self.client:
                        await self.client.disconnect()
            
            success = loop.run_until_complete(auth_async())
            self.auth_finished.emit(success, self.phone)
            
        finally:
            loop.close()

# --- Classe pour le worker de signalement ---
class ReportWorker(QThread):
    update_log = pyqtSignal(str)
    report_finished = pyqtSignal(str, bool)

    def __init__(self, api_id, api_hash, phone, proxy, target_entity_str, report_reason_type, custom_message="", is_bot=False):
        super().__init__()
        self.api_id = api_id
        self.api_hash = api_hash
        self.phone = phone
        self.proxy = proxy
        self.target_entity_str = target_entity_str
        self.report_reason_type = report_reason_type
        self.custom_message = custom_message
        self.is_bot = is_bot
        self.client = None
        self.running = True

    def stop(self):
        self.running = False
        if self.client:
            try:
                if self.client.is_connected():
                    loop = asyncio.new_event_loop()
                    loop.run_until_complete(self.client.disconnect())
                    loop.close()
            except:
                pass

    def run(self):
        # Créer une nouvelle boucle pour ce thread
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        try:
            # Configuration du proxy
            proxy_config = None
            if self.proxy and self.proxy != "Aucun":
                try:
                    if "://" in self.proxy:
                        scheme, addr_port = self.proxy.split('://', 1)
                    else:
                        scheme = 'socks5'
                        addr_port = self.proxy

                    parts = addr_port.split(':')
                    if '@' in parts[0]:
                        auth_parts = parts[0].split('@')
                        user_pass = auth_parts[0]
                        ip_port_parts = auth_parts[1].split(':')
                        user, password = user_pass.split(':', 1)
                        ip = ip_port_parts[0]
                        port = int(ip_port_parts[1]) if len(ip_port_parts) > 1 else 1080
                        proxy_config = (scheme, ip, port, True, user, password)
                    elif len(parts) == 2:
                        ip, port = parts[0], int(parts[1])
                        proxy_config = (scheme, ip, port)
                    else:
                        self.update_log.emit(f"[{self.phone}] Proxy mal formaté")
                        self.report_finished.emit(self.phone, False)
                        return
                except Exception as e:
                    self.update_log.emit(f"[{self.phone}] Erreur proxy: {e}")
                    self.report_finished.emit(self.phone, False)
                    return

            os.makedirs('sessions', exist_ok=True)
            session_name = f'sessions/{"bot_" + self.phone if self.is_bot else self.phone}'
            
            self.client = TelegramClient(session_name, self.api_id, self.api_hash, proxy=proxy_config)

            async def report_async():
                try:
                    self.update_log.emit(f"[{self.phone}] Connexion...")
                    await self.client.connect()

                    if self.is_bot:
                        await self.client.start(bot_token=self.phone)
                        self.update_log.emit(f"[{self.phone}] Bot connecté")
                    else:
                        if not await self.client.is_user_authorized():
                            self.update_log.emit(f"[{self.phone}] Session invalide")
                            return False
                        self.update_log.emit(f"[{self.phone}] Connecté")

                    # Résolution de la cible
                    try:
                        entity = await self.client.get_entity(self.target_entity_str)
                    except Exception as e:
                        self.update_log.emit(f"[{self.phone}] Cible invalide: {e}")
                        return False

                    # Mapping des raisons
                    reason_map = {
                        "child abuse": InputReportReasonChildAbuse(),
                        "scam or fraud": InputReportReasonFake(),
                        "illegal goods and services": InputReportReasonOther(),
                        "illegal adult content": InputReportReasonPornography(),
                        "spam": InputReportReasonSpam(),
                        "violence": InputReportReasonViolence()
                    }
                    
                    reason_object = reason_map.get(self.report_reason_type, InputReportReasonOther())
                    report_message = self.custom_message if self.custom_message else "Report"

                    self.update_log.emit(f"[{self.phone}] Signalement en cours...")
                    
                    # Méthode 1: ReportRequest (la plus standard)
                    try:
                        result = await self.client(ReportRequest(
                            peer=entity,
                            reason=[reason_object],
                            message=report_message
                        ))
                        self.update_log.emit(f"[{self.phone}] ✅ Succès!")
                        return True
                    except Exception as e1:
                        self.update_log.emit(f"[{self.phone}] Méthode 1 échouée, essai méthode 2...")
                        
                        # Méthode 2: ReportSpamRequest
                        try:
                            from telethon.tl.functions.messages import ReportSpamRequest
                            result = await self.client(ReportSpamRequest(
                                peer=entity
                            ))
                            self.update_log.emit(f"[{self.phone}] ✅ Succès (méthode 2)!")
                            return True
                        except Exception as e2:
                            self.update_log.emit(f"[{self.phone}] ❌ Échec: {e2}")
                            return False

                except FloodWaitError as e:
                    self.update_log.emit(f"[{self.phone}] ⚠️ Flood: {e.seconds}s")
                    return False
                except Exception as e:
                    self.update_log.emit(f"[{self.phone}] ❌ Erreur: {type(e).__name__}: {e}")
                    return False
                finally:
                    if self.client and self.client.is_connected():
                        await self.client.disconnect()
            
            success = loop.run_until_complete(report_async())
            self.report_finished.emit(self.phone, success)
            
        finally:
            loop.close()

# --- Interface principale ---
class MassReportApp(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("@G_e_m_ma - Telegram Mass Reporter")
        self.setGeometry(100, 100, 1400, 950)
        
        self.colors = [QColor("#FF3366"), QColor("#33FF99"), QColor("#3399FF"),
                       QColor("#FFCC33"), QColor("#FF66FF"), QColor("#66FFFF")]
        self.gemdev_index = 0
        
        self.available_accounts = []  # (api_id, api_hash, phone, is_bot)
        self.active_proxies = []
        self.auth_workers = []
        self.report_workers = []
        
        self.report_types = ["child abuse", "scam or fraud", "illegal goods and services", 
                            "illegal adult content", "spam", "violence"]
        
        self.is_reporting_active = False
        self.account_rotation_index = 0
        self.proxy_rotation_index = 0
        self.report_type_rotation_index = 0

        self.init_ui()
        self.load_configurations()
        self.setup_animation()

        self.report_timer = QTimer(self)
        self.report_timer.timeout.connect(self.start_next_report_cycle)
        self.report_interval = 5000

    def init_ui(self):
        self.setStyleSheet("""
            QWidget { 
                background-color: #1a1a2a; 
                color: #ffffff; 
                font-family: 'Segoe UI'; 
                font-size: 13px;
            }
            QGroupBox { 
                background-color: #252535; 
                border: 2px solid #353545; 
                border-radius: 10px; 
                margin-top: 15px; 
                padding-top: 15px; 
                font-weight: bold; 
                font-size: 14px;
            }
            QGroupBox::title { 
                subcontrol-origin: margin; 
                subcontrol-position: top center; 
                padding: 0 15px; 
                color: #ffaa00; 
                background-color: #252535;
                border-radius: 5px;
            }
            QLineEdit, QTextEdit, QSpinBox { 
                background-color: #353545; 
                border: 2px solid #454555; 
                border-radius: 6px; 
                padding: 8px; 
                color: #ffffff; 
                font-size: 13px;
            }
            QLineEdit:focus, QTextEdit:focus { 
                border-color: #ffaa00; 
                background-color: #3d3d4d;
            }
            QPushButton { 
                background-color: #353545; 
                border: 2px solid #454555; 
                border-radius: 6px; 
                padding: 10px; 
                color: #ffffff; 
                font-weight: bold; 
                font-size: 13px;
            }
            QPushButton:hover { 
                background-color: #454555; 
                border-color: #ffaa00; 
            }
            QPushButton:disabled { 
                background-color: #2a2a3a; 
                color: #666; 
                border-color: #3a3a4a;
            }
            QCheckBox { 
                color: #ffffff; 
                font-size: 13px; 
                spacing: 8px;
                padding: 5px;
            }
            QCheckBox::indicator { 
                width: 20px; 
                height: 20px; 
                border-radius: 4px; 
                border: 2px solid #454555; 
                background-color: #353545; 
            }
            QCheckBox::indicator:checked { 
                background-color: #ffaa00; 
                border-color: #ffaa00; 
            }
            QRadioButton { 
                color: #ffffff; 
                font-size: 13px; 
                spacing: 8px;
            }
            QRadioButton::indicator { 
                width: 20px; 
                height: 20px; 
                border-radius: 10px; 
                border: 2px solid #454555; 
                background-color: #353545; 
            }
            QRadioButton::indicator:checked { 
                background-color: #ffaa00; 
                border-color: #ffaa00; 
            }
            QTabWidget::pane { 
                border: 2px solid #353545; 
                border-radius: 8px; 
                background-color: #252535; 
            }
            QTabBar::tab { 
                background-color: #353545; 
                color: #ffffff; 
                padding: 8px 15px; 
                border-top-left-radius: 6px; 
                border-top-right-radius: 6px; 
                font-size: 13px;
            }
            QTabBar::tab:selected { 
                background-color: #ffaa00; 
                color: #1a1a2a; 
                font-weight: bold;
            }
            QProgressBar { 
                border: 2px solid #353545; 
                border-radius: 5px; 
                text-align: center; 
                color: #ffffff; 
                background-color: #252535;
            }
            QProgressBar::chunk { 
                background-color: #ffaa00; 
                border-radius: 3px;
            }
            QLabel { 
                color: #ffffff; 
                font-size: 13px;
            }
            QScrollArea { 
                border: none; 
                background-color: transparent;
            }
        """)

        main_layout = QVBoxLayout(self)
        main_layout.setSpacing(15)
        main_layout.setContentsMargins(20, 20, 20, 20)

        # Header
        header_layout = QHBoxLayout()
        self.title_label = QLabel("@G_e_m_ma")
        self.title_label.setFont(QFont("Segoe UI", 36, QFont.Weight.Bold))
        header_layout.addWidget(self.title_label)
        header_layout.addStretch()
        
        version_label = QLabel("v3.3 | Mass Reporter Pro")
        version_label.setFont(QFont("Segoe UI", 16))
        version_label.setStyleSheet("color: #888;")
        header_layout.addWidget(version_label)
        main_layout.addLayout(header_layout)

        # Séparateur
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet("background-color: #353545; max-height: 2px;")
        main_layout.addWidget(sep)

        # Zone principale avec scroll
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background-color: transparent; }")
        
        scroll_widget = QWidget()
        scroll_layout = QVBoxLayout(scroll_widget)
        scroll_layout.setSpacing(15)

        # Zone de configuration
        config_layout = QHBoxLayout()
        config_layout.setSpacing(20)

        # Colonne gauche
        left_col = QVBoxLayout()

        # Cible
        target_group = QGroupBox("🎯 CIBLE DU SIGNALEMENT")
        target_group.setStyleSheet("QGroupBox { font-size: 15px; }")
        target_layout = QVBoxLayout()
        target_layout.setSpacing(10)
        
        target_label = QLabel("Entrez l'utilisateur, groupe ou canal à signaler:")
        target_label.setStyleSheet("font-size: 13px; color: #ffaa00;")
        target_layout.addWidget(target_label)
        
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("@username ou https://t.me/...")
        self.target_input.setMinimumHeight(40)
        self.target_input.setStyleSheet("font-size: 14px;")
        target_layout.addWidget(self.target_input)
        
        target_group.setLayout(target_layout)
        left_col.addWidget(target_group)

        # Options de signalement
        options_group = QGroupBox("⚙️ OPTIONS DE SIGNALEMENT")
        options_group.setStyleSheet("QGroupBox { font-size: 15px; }")
        options_layout = QVBoxLayout()
        options_layout.setSpacing(15)

        types_label = QLabel("📋 TYPES DE SIGNALEMENT À UTILISER:")
        types_label.setStyleSheet("font-size: 14px; color: #ffaa00; font-weight: bold; margin-top: 5px;")
        options_layout.addWidget(types_label)

        # Grille pour les types
        grid_widget = QWidget()
        grid_widget.setStyleSheet("background-color: #2a2a3a; border-radius: 8px; padding: 10px;")
        grid_layout = QGridLayout(grid_widget)
        grid_layout.setSpacing(15)

        self.report_checkboxes = {}
        descriptions = {
            "child abuse": "🚸 Pédophilie / maltraitance",
            "scam or fraud": "💰 Arnaque / fraude",
            "illegal goods and services": "📦 Produits illégaux",
            "illegal adult content": "🔞 Contenu adulte illégal",
            "spam": "📧 Spam / publicité",
            "violence": "⚔️ Violence / harcèlement"
        }

        for i, r_type in enumerate(self.report_types):
            cb = QCheckBox(descriptions.get(r_type, r_type.title()))
            cb.setChecked(True)
            cb.setStyleSheet("""
                QCheckBox { 
                    font-size: 13px; 
                    padding: 8px;
                    background-color: #353545;
                    border-radius: 5px;
                }
                QCheckBox:hover { 
                    background-color: #454555;
                }
            """)
            self.report_checkboxes[r_type] = cb
            grid_layout.addWidget(cb, i // 2, i % 2)

        options_layout.addWidget(grid_widget)

        # Message personnalisé
        msg_label = QLabel("📝 MESSAGE PERSONNALISÉ (optionnel):")
        msg_label.setStyleSheet("font-size: 14px; color: #ffaa00; font-weight: bold; margin-top: 10px;")
        options_layout.addWidget(msg_label)
        
        self.custom_message = QLineEdit()
        self.custom_message.setPlaceholderText("Entrez votre message personnalisé pour le signalement...")
        self.custom_message.setMinimumHeight(40)
        self.custom_message.setStyleSheet("font-size: 14px;")
        options_layout.addWidget(self.custom_message)

        # Intervalle
        interval_widget = QWidget()
        interval_widget.setStyleSheet("background-color: #2a2a3a; border-radius: 8px; padding: 10px;")
        interval_layout = QHBoxLayout(interval_widget)
        
        interval_label = QLabel("⏱️ INTERVALLE ENTRE LES REPORTS:")
        interval_label.setStyleSheet("font-size: 14px; color: #ffaa00; font-weight: bold;")
        interval_layout.addWidget(interval_label)
        
        self.interval_spin = QSpinBox()
        self.interval_spin.setRange(1, 60)
        self.interval_spin.setValue(5)
        self.interval_spin.setSuffix(" secondes")
        self.interval_spin.setMinimumHeight(35)
        self.interval_spin.setStyleSheet("font-size: 14px; font-weight: bold;")
        self.interval_spin.valueChanged.connect(lambda v: setattr(self, 'report_interval', v * 1000))
        interval_layout.addWidget(self.interval_spin)
        interval_layout.addStretch()
        
        options_layout.addWidget(interval_widget)
        options_group.setLayout(options_layout)
        left_col.addWidget(options_group)

        # Colonne droite
        right_col = QVBoxLayout()

        # Configuration des comptes
        accounts_group = QGroupBox("👥 CONFIGURATION DES COMPTES")
        accounts_group.setStyleSheet("QGroupBox { font-size: 15px; }")
        accounts_layout = QVBoxLayout()

        tabs = QTabWidget()
        tabs.setStyleSheet("QTabWidget { font-size: 13px; }")

        # Utilisateurs
        users_tab = QWidget()
        users_layout = QVBoxLayout()
        
        users_info = QLabel("Format: api_id:api_hash:numéro_de_téléphone")
        users_info.setStyleSheet("color: #ffaa00; font-weight: bold; padding: 5px;")
        users_layout.addWidget(users_info)
        
        users_example = QLabel("Exemple: 12345:1a2b3c4d5e6f7g8h9i0j:+33612345678")
        users_example.setStyleSheet("color: #888; font-size: 12px; padding: 5px;")
        users_layout.addWidget(users_example)
        
        self.users_text = QTextEdit()
        self.users_text.setPlaceholderText("Entrez vos comptes utilisateurs ici (un par ligne)...")
        self.users_text.setMinimumHeight(150)
        self.users_text.setStyleSheet("font-size: 13px;")
        users_layout.addWidget(self.users_text)
        
        auth_users_btn = QPushButton("🔐 AUTHENTIFIER LES UTILISATEURS")
        auth_users_btn.setStyleSheet("""
            QPushButton { 
                background-color: #00AA55; 
                border: none; 
                padding: 12px;
                font-size: 14px;
            }
            QPushButton:hover { background-color: #00CC66; }
        """)
        auth_users_btn.clicked.connect(lambda: self.authenticate_accounts(False))
        users_layout.addWidget(auth_users_btn)
        
        users_tab.setLayout(users_layout)
        tabs.addTab(users_tab, "👤 UTILISATEURS")

        # Bots
        bots_tab = QWidget()
        bots_layout = QVBoxLayout()
        
        bots_info = QLabel("Format: api_id:api_hash:token_du_bot")
        bots_info.setStyleSheet("color: #ffaa00; font-weight: bold; padding: 5px;")
        bots_layout.addWidget(bots_info)
        
        bots_example = QLabel("Exemple: 12345:1a2b3c4d5e6f7g8h9i0j:1234567890:ABCdefGHIjklMNOpqrsTUVwxyz")
        bots_example.setStyleSheet("color: #888; font-size: 12px; padding: 5px;")
        bots_layout.addWidget(bots_example)
        
        self.bots_text = QTextEdit()
        self.bots_text.setPlaceholderText("Entrez vos bots ici (un par ligne)...")
        self.bots_text.setMinimumHeight(150)
        self.bots_text.setStyleSheet("font-size: 13px;")
        bots_layout.addWidget(self.bots_text)
        
        bots_tab.setLayout(bots_layout)
        tabs.addTab(bots_tab, "🤖 BOTS")

        # Proxies
        proxies_tab = QWidget()
        proxies_layout = QVBoxLayout()
        
        proxies_info = QLabel("Format: IP:PORT ou socks5://user:pass@IP:PORT")
        proxies_info.setStyleSheet("color: #ffaa00; font-weight: bold; padding: 5px;")
        proxies_layout.addWidget(proxies_info)
        
        proxies_example = QLabel("Exemple: 192.168.1.1:1080 ou socks5://user:pass@45.67.89.10:1080")
        proxies_example.setStyleSheet("color: #888; font-size: 12px; padding: 5px;")
        proxies_layout.addWidget(proxies_example)
        
        self.proxies_text = QTextEdit()
        self.proxies_text.setPlaceholderText("Entrez vos proxies ici (un par ligne)...")
        self.proxies_text.setMinimumHeight(150)
        self.proxies_text.setStyleSheet("font-size: 13px;")
        proxies_layout.addWidget(self.proxies_text)
        
        proxies_tab.setLayout(proxies_layout)
        tabs.addTab(proxies_tab, "🌐 PROXIES")

        accounts_layout.addWidget(tabs)
        accounts_group.setLayout(accounts_layout)
        right_col.addWidget(accounts_group)

        # Mode de rotation
        rotation_group = QGroupBox("🔄 MODE DE ROTATION")
        rotation_group.setStyleSheet("QGroupBox { font-size: 15px; }")
        rotation_layout = QHBoxLayout()
        rotation_layout.setSpacing(20)
        
        self.rotation_random = QRadioButton("🎲 ALÉATOIRE")
        self.rotation_random.setStyleSheet("font-size: 14px; padding: 8px;")
        self.rotation_sequential = QRadioButton("📊 SÉQUENTIEL")
        self.rotation_sequential.setStyleSheet("font-size: 14px; padding: 8px;")
        self.rotation_sequential.setChecked(True)
        
        rotation_layout.addWidget(self.rotation_random)
        rotation_layout.addWidget(self.rotation_sequential)
        rotation_layout.addStretch()
        
        rotation_group.setLayout(rotation_layout)
        right_col.addWidget(rotation_group)

        # Statistiques
        stats_group = QGroupBox("📊 STATISTIQUES")
        stats_group.setStyleSheet("QGroupBox { font-size: 15px; }")
        stats_layout = QHBoxLayout()
        stats_layout.setSpacing(25)
        
        self.stats_users = QLabel("👤 Utilisateurs: 0")
        self.stats_users.setStyleSheet("font-size: 14px; color: #33FF99; font-weight: bold;")
        stats_layout.addWidget(self.stats_users)
        
        self.stats_bots = QLabel("🤖 Bots: 0")
        self.stats_bots.setStyleSheet("font-size: 14px; color: #3399FF; font-weight: bold;")
        stats_layout.addWidget(self.stats_bots)
        
        self.stats_proxies = QLabel("🌐 Proxies: 0")
        self.stats_proxies.setStyleSheet("font-size: 14px; color: #FFCC33; font-weight: bold;")
        stats_layout.addWidget(self.stats_proxies)
        
        self.stats_reports = QLabel("📝 Reports: 0")
        self.stats_reports.setStyleSheet("font-size: 14px; color: #FF66FF; font-weight: bold;")
        stats_layout.addWidget(self.stats_reports)
        
        stats_layout.addStretch()
        stats_group.setLayout(stats_layout)
        right_col.addWidget(stats_group)

        # Barre de progression
        self.auth_progress = QProgressBar()
        self.auth_progress.setVisible(False)
        self.auth_progress.setMinimumHeight(25)
        self.auth_progress.setStyleSheet("font-size: 13px;")
        right_col.addWidget(self.auth_progress)

        config_layout.addLayout(left_col, 45)
        config_layout.addLayout(right_col, 55)
        scroll_layout.addLayout(config_layout)

        # Boutons de contrôle
        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(15)

        self.start_btn = QPushButton("🚀 DÉMARRER LE MASS REPORTING")
        self.start_btn.setStyleSheet("""
            QPushButton { 
                background-color: #00AA55; 
                border: none; 
                padding: 18px;
                font-size: 16px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #00CC66; }
        """)
        self.start_btn.clicked.connect(self.toggle_reporting)
        btn_layout.addWidget(self.start_btn)

        self.stop_btn = QPushButton("⛔ ARRÊTER")
        self.stop_btn.setStyleSheet("""
            QPushButton { 
                background-color: #CC3333; 
                border: none; 
                padding: 18px;
                font-size: 16px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #DD4444; }
        """)
        self.stop_btn.clicked.connect(self.stop_reporting)
        self.stop_btn.setEnabled(False)
        btn_layout.addWidget(self.stop_btn)

        self.load_btn = QPushButton("🔄 CHARGER LA CONFIGURATION")
        self.load_btn.setStyleSheet("""
            QPushButton { 
                background-color: #555566; 
                border: none; 
                padding: 18px;
                font-size: 16px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #666677; }
        """)
        self.load_btn.clicked.connect(self.load_configurations)
        btn_layout.addWidget(self.load_btn)

        self.clear_btn = QPushButton("🗑️ EFFACER LE JOURNAL")
        self.clear_btn.setStyleSheet("""
            QPushButton { 
                background-color: #555566; 
                border: none; 
                padding: 18px;
                font-size: 16px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #666677; }
        """)
        self.clear_btn.clicked.connect(self.clear_log)
        btn_layout.addWidget(self.clear_btn)

        scroll_layout.addLayout(btn_layout)

        # Zone de log
        log_group = QGroupBox("📝 JOURNAL DES OPÉRATIONS")
        log_group.setStyleSheet("QGroupBox { font-size: 15px; }")
        log_layout = QVBoxLayout()
        
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setFont(QFont("Consolas", 11))
        self.log_text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a2a;
                border: 2px solid #353545;
                border-radius: 8px;
                color: #aaffaa;
                font-family: 'Consolas', monospace;
                padding: 10px;
            }
        """)
        log_layout.addWidget(self.log_text)
        
        log_group.setLayout(log_layout)
        scroll_layout.addWidget(log_group)

        # Status bar
        self.status_label = QLabel("✅ PRÊT - Configurez vos comptes et démarrez le reporting")
        self.status_label.setStyleSheet("color: #ffaa00; font-size: 14px; font-weight: bold; padding: 10px;")
        scroll_layout.addWidget(self.status_label)

        scroll.setWidget(scroll_widget)
        main_layout.addWidget(scroll)

    def setup_animation(self):
        self.anim_timer = QTimer(self)
        self.anim_timer.timeout.connect(self.animate_title)
        self.anim_timer.start(300)

    def animate_title(self):
        color = self.colors[self.gemdev_index % len(self.colors)]
        self.gemdev_index += 1
        self.title_label.setStyleSheet(f"color: {color.name()}; font-weight: bold; font-size: 36px;")

    def log(self, msg):
        from datetime import datetime
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.append(f"[{ts}] {msg}")
        cursor = self.log_text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.log_text.setTextCursor(cursor)

    def clear_log(self):
        self.log_text.clear()
        self.log("🧹 Journal effacé")

    def load_configurations(self):
        self.available_accounts = []
        self.active_proxies = []
        
        # Utilisateurs
        users_text = self.users_text.toPlainText().strip()
        users_count = 0
        if users_text:
            for line in users_text.split('\n'):
                line = line.strip()
                if line and not line.startswith('#'):
                    parts = line.split(':')
                    if len(parts) >= 3:
                        api_id = parts[0].strip()
                        api_hash = parts[1].strip()
                        phone = ':'.join(parts[2:]).strip()
                        self.available_accounts.append((api_id, api_hash, phone, False))
                        users_count += 1
        
        # Bots
        bots_text = self.bots_text.toPlainText().strip()
        bots_count = 0
        if bots_text:
            for line in bots_text.split('\n'):
                line = line.strip()
                if line and not line.startswith('#'):
                    parts = line.split(':')
                    if len(parts) >= 3:
                        api_id = parts[0].strip()
                        api_hash = parts[1].strip()
                        token = ':'.join(parts[2:]).strip()
                        self.available_accounts.append((api_id, api_hash, token, True))
                        bots_count += 1
        
        # Proxies
        proxies_text = self.proxies_text.toPlainText().strip()
        if proxies_text:
            for line in proxies_text.split('\n'):
                line = line.strip()
                if line and not line.startswith('#'):
                    self.active_proxies.append(line)
        
        self.stats_users.setText(f"👤 Utilisateurs: {users_count}")
        self.stats_bots.setText(f"🤖 Bots: {bots_count}")
        self.stats_proxies.setText(f"🌐 Proxies: {len(self.active_proxies)}")
        self.log(f"✅ Configuration chargée: {users_count} utilisateurs, {bots_count} bots, {len(self.active_proxies)} proxies")
        self.status_label.setText("✅ Configuration chargée avec succès")

    def authenticate_accounts(self, is_bot):
        text_edit = self.bots_text if is_bot else self.users_text
        accounts_text = text_edit.toPlainText().strip()
        
        if not accounts_text:
            QMessageBox.warning(self, "Attention", "Aucun compte à authentifier")
            return
        
        accounts = []
        for line in accounts_text.split('\n'):
            line = line.strip()
            if line and not line.startswith('#'):
                parts = line.split(':')
                if len(parts) >= 3:
                    api_id = parts[0].strip()
                    api_hash = parts[1].strip()
                    phone = ':'.join(parts[2:]).strip()
                    accounts.append((api_id, api_hash, phone))
        
        if not accounts:
            return
        
        proxy = None
        if self.active_proxies:
            reply = QMessageBox.question(self, "Proxy", "Utiliser un proxy pour l'authentification?",
                                       QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
            if reply == QMessageBox.StandardButton.Yes:
                proxy, ok = QInputDialog.getItem(self, "Proxy", "Choisissez un proxy:", self.active_proxies, 0, False)
                if not ok:
                    proxy = None
        
        self.auth_progress.setVisible(True)
        self.auth_progress.setMaximum(len(accounts))
        self.auth_progress.setValue(0)
        
        for i, (api_id, api_hash, phone) in enumerate(accounts):
            self.auth_single(api_id, api_hash, phone, proxy, i + 1)

    def auth_single(self, api_id, api_hash, phone, proxy, progress):
        worker = AccountAuthWorker(api_id, api_hash, phone, proxy)
        worker.auth_log.connect(self.log)
        
        def on_finished(success, phone_num):
            self.auth_progress.setValue(progress)
            if progress >= self.auth_progress.maximum():
                self.auth_progress.setVisible(False)
            self.auth_workers.remove(worker)
        
        worker.auth_finished.connect(on_finished)
        self.auth_workers.append(worker)
        worker.start()
        
        QTimer.singleShot(2000, lambda: self.request_code(worker, phone))

    def request_code(self, worker, phone):
        code, ok = QInputDialog.getText(self, "Code de vérification", 
                                       f"Entrez le code reçu pour {phone}:")
        if ok and code:
            worker.set_auth_code(code)
            QTimer.singleShot(2000, lambda: self.request_2fa(worker, phone))

    def request_2fa(self, worker, phone):
        pwd, ok = QInputDialog.getText(self, "Mot de passe 2FA", 
                                      f"Entrez le mot de passe 2FA pour {phone}:", 
                                      QLineEdit.EchoMode.Password)
        if ok and pwd:
            worker.set_auth_password(pwd)

    def toggle_reporting(self):
        if not self.is_reporting_active:
            self.start_reporting()
        else:
            self.stop_reporting()

    def start_reporting(self):
        if not self.available_accounts:
            self.log("❌ Erreur: Aucun compte configuré")
            self.status_label.setText("❌ Erreur: Aucun compte configuré")
            return
        
        if not self.target_input.text().strip():
            self.log("❌ Erreur: Aucune cible spécifiée")
            self.status_label.setText("❌ Erreur: Aucune cible spécifiée")
            return
        
        selected = [t for t, cb in self.report_checkboxes.items() if cb.isChecked()]
        if not selected:
            self.log("❌ Erreur: Aucun type de signalement sélectionné")
            self.status_label.setText("❌ Erreur: Aucun type de signalement sélectionné")
            return
        
        self.is_reporting_active = True
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.log("🚀 Démarrage du mass reporting...")
        self.status_label.setText("🚀 Mass reporting en cours...")
        
        if self.rotation_sequential.isChecked():
            self.account_rotation_index = 0
            self.proxy_rotation_index = 0
            self.report_type_rotation_index = 0
        
        self.start_next_report_cycle()

    def stop_reporting(self):
        self.is_reporting_active = False
        self.report_timer.stop()
        
        for w in self.report_workers:
            w.stop()
        
        self.report_workers.clear()
        
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.log("⛔ Mass reporting arrêté")
        self.status_label.setText("⛔ Mass reporting arrêté")

    def start_next_report_cycle(self):
        if not self.is_reporting_active:
            return
        
        if not self.available_accounts:
            self.log("❌ Plus de comptes disponibles")
            self.stop_reporting()
            return
        
        selected = [t for t, cb in self.report_checkboxes.items() if cb.isChecked()]
        if not selected:
            self.stop_reporting()
            return
        
        # Sélection du compte
        if self.rotation_random.isChecked():
            acc = random.choice(self.available_accounts)
        else:
            acc = self.available_accounts[self.account_rotation_index % len(self.available_accounts)]
            self.account_rotation_index += 1
        
        api_id, api_hash, phone, is_bot = acc
        
        # Sélection du proxy
        proxy = None
        if self.active_proxies:
            if self.rotation_random.isChecked():
                proxy = random.choice(self.active_proxies)
            else:
                proxy = self.active_proxies[self.proxy_rotation_index % len(self.active_proxies)]
                self.proxy_rotation_index += 1
        
        # Sélection du type
        if self.rotation_random.isChecked():
            rtype = random.choice(selected)
        else:
            rtype = selected[self.report_type_rotation_index % len(selected)]
            self.report_type_rotation_index += 1
        
        # Création et démarrage du worker
        worker = ReportWorker(
            api_id, api_hash, phone, proxy,
            self.target_input.text().strip(),
            rtype,
            self.custom_message.text().strip(),
            is_bot
        )
        
        worker.update_log.connect(self.log)
        worker.report_finished.connect(self.on_report_finished)
        
        self.report_workers.append(worker)
        worker.start()
        
        # Mise à jour des statistiques
        current = int(self.stats_reports.text().split(': ')[1])
        self.stats_reports.setText(f"📝 Reports: {current + 1}")
        
        self.report_timer.start(self.report_interval)

    def on_report_finished(self, phone, success):
        for w in self.report_workers[:]:
            if w.phone == phone and not w.isRunning():
                self.report_workers.remove(w)
                break

def main():
    app = QApplication(sys.argv)
    
    # Création du dossier sessions
    os.makedirs('sessions', exist_ok=True)
    
    # Application du style Fusion
    app.setStyle('Fusion')
    
    # Création et affichage de la fenêtre
    window = MassReportApp()
    window.show()
    
    sys.exit(app.exec())

if __name__ == "__main__":
    main()