#!/usr/bin/python3 -su

## Copyright (C) 2018 - 2025 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

import sys
import signal

from PyQt5 import QtCore, QtGui, QtWidgets
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QCursor, QTextCursor
from PyQt5.QtWidgets import *

from subprocess import call, Popen, PIPE

import os
import re
import glob
import tempfile

from . import tor_status, tor_bootstrap, torrc_gen, info


class TorControlPanel(QDialog):
    def __init__(self):
        super(TorControlPanel, self).__init__()

        ## Make sure torrc exists.
        command = 'leaprun tor-config-sane'
        call(command, shell=True)

        self.setMinimumSize(650, 465)

        icons_path = '/usr/share/tor-control-panel/'
        self.refresh_icon = QtGui.QIcon(icons_path + 'refresh.png')
        self.exit_icon = QtGui.QIcon(icons_path + 'Exit.png')

        self.restart_icon = QtGui.QIcon(icons_path + 'restart.png')
        self.stop_icon = QtGui.QIcon(icons_path + 'stop.png')
        self.tool_icon = QtGui.QIcon(icons_path + 'tools.png')
        self.info_icon = QtGui.QIcon(icons_path + 'help.png')
        self.back_icon = QtGui.QIcon(icons_path + 'prev.png')
        self.accept_icon = QtGui.QIcon(icons_path + 'accept_icon.png')
        self.onions_icon = QtGui.QIcon(icons_path + 'onion.png')
        self.newid_icon = QtGui.QIcon(icons_path + 'newnym.png')

        self.tor_status_color = ['green', '#AF0000', '#AF0000', 'orange',
                                 'orange', '#AF0000']
        self.tor_status_list = ['running', 'stopped', 'disabled',
                                'disabled-running', 'acquiring', 'no_controller']

        self.message = ''
        self.tor_message = info.tor_stopped()
        self.tor_running_path = '/run/tor/tor.pid'
        self.torrc_file_path =  '/usr/local/etc/torrc.d/40_tor_control_panel.conf'

        ## TODO: There is no advantage and some disadvantages to having these
        ## be in a list. Break them into three separate variables so that we
        ## can use meaningful names in comparisons later on.
        self.button_name = ['systemd &journal', 'Tor &log', '&torrc']

        self.journal_command = ['leaprun',
                                'tor-control-panel-read-tor-default-log']

        self.bridges = ['None',
                        'obfs4',
                        'snowflake',
                        'meek',
                        'Custom bridges']

        self.default_bridges = ['None',
                                'obfs4',
                                'snowflake',
                                'meek']

        self.proxies = ['None',
                        'HTTP / HTTPS',
                        'SOCKS4',
                        'SOCKS5']

        ## TODO: Try to get rid of use_custom_bridges, see
        ## anon_connection_wizard.py
        self.use_default_bridges = False
        self.use_custom_bridges = False
        self.use_proxy = False

        self.tor_log = '/run/tor/log'

        self.tor_log_tempfile = tempfile.NamedTemporaryFile()
        self.tor_log_html = self.tor_log_tempfile.name

        # tor log HTML style
        self.warn_style = '<span style="background-color:yellow">{}' \
            .format('[warn]')
        self.error_style = '<span style="background-color:red">{}' \
            .format('[error]')

        # Has to be declared here to make the messagebox modal.
        # See lines 502 and 624.
        ## TODO: Except it's not lines 502 and 624 anymore because of comment
        ## additions. Point to subroutines instead.
        ##
        ## TODO: This variable needs a better name.
        self.valid_custom_bridges = QMessageBox(QMessageBox.Warning, 'Warning',
                                                    info.invalid_custom_bridges(), QMessageBox.Ok)

        ## TODO: This variable needs a better name.
        self.valid_proxy = QMessageBox(QMessageBox.Warning, 'Warning',
                                    info.invalid_ip_port(), QMessageBox.Ok)

        self.bootstrap_done = True

        ## TODO: Need names more descriptive than tab[0-9]+.
        ##
        ## TODO: The UI building here is messy and hard to follow. It should
        ## be refactored so that the UI is built in a methodical way the user
        ## can picture in their mind while reading the code, if at all
        ## possible.
        self.tabs = QTabWidget()
        self.tab1 = QWidget()
        self.tab2 = QWidget()
        self.tab3 = QWidget()

        self.button_layout = QHBoxLayout()
        self.quit_button = QPushButton(self.exit_icon, ' Exit')
        self.quit_button.clicked.connect(self.quit)

        ## TODO: The button_box here is unused.
        self.button_box = QFrame()
        self.button_layout.addWidget(self.quit_button)
        self.button_layout.setAlignment(Qt.AlignRight)

        self.layout = QVBoxLayout()
        self.layout.addWidget(self.tabs)
        self.layout.addLayout(self.button_layout)
        self.setLayout(self.layout)

        self.tab1_layout = QVBoxLayout(self.tab1)
        self.info_frame = QFrame()
        ## TODO: Rename this to self.info_layout.
        self.frame_layout = QGridLayout(self.info_frame)
        self.frame_layout.setAlignment(Qt.AlignTop)

        self.status = QPushButton()
        self.status.setEnabled(False)
        ## TODO: More unnecessary one-indexing of rows.
        self.frame_layout.addWidget(self.status, 1, 0, 1, 1)
        self.tor_message_browser = QTextBrowser()
        self.frame_layout.addWidget(self.tor_message_browser, 1, 1, 2, 1)
        self.bootstrap_progress = QProgressBar()
        self.frame_layout.addWidget(self.bootstrap_progress, 2, 1, 1, 1)

        self.user_frame = QFrame()
        self.user_layout = QHBoxLayout(self.user_frame)
        ## TODO: Rename this to config_group_box or similar.
        self.config_frame = QGroupBox()

        self.bridges_label = QLabel()
        self.bridge_type = QLabel()
        self.bridges_combo = QComboBox()
        for bridge in self.bridges:
            self.bridges_combo.addItem(bridge)
        self.bridges_combo.insertSeparator(1)
        ## TODO: Is 7 really the right index here? Shouldn't it be 6, assuming
        ## zero-indexing?
        self.bridges_combo.insertSeparator(7)
        self.bridges_combo.addItem('Disable network')
        self.bridge_info_button = QPushButton(self.info_icon, '')
        self.bridge_info_button.clicked.connect(info.show_help_censorship)

        ## TODO: We have multiple labels related to proxies, proxy_label is
        ## not a descriptive enough name.
        self.proxy_label = QLabel()
        self.proxy_type = QLabel()
        self.proxy_combo = QComboBox()
        for proxy in self.proxies:
            self.proxy_combo.addItem(proxy)
        self.proxy_combo.insertSeparator(1)
        self.proxy_combo.currentIndexChanged.connect(
            lambda: self.proxy_settings_show(self.proxy_combo.currentText()))

        self.proxy_info_button = QPushButton(self.info_icon, '')
        self.proxy_info_button.clicked.connect(info.show_proxy_help)

        ## TODO: This widget needs a better name; it is not the layout for
        ## the config_frame (which is itself incorrectly named), it's a layout
        ## within another layout. This should probably be called something like
        ## bridge_proxy_select_layout.
        self.config_frame_layout = QGridLayout()
        ## TODO: One-indexing of rows again.
        self.config_frame_layout.addWidget(self.bridges_label, 1, 0)
        ## TODO: Why are two widgets being put in the same cell?
        self.config_frame_layout.addWidget(self.bridge_type, 1, 1)
        self.config_frame_layout.addWidget(self.bridges_combo, 1, 1)
        self.config_frame_layout.addWidget(self.bridge_info_button, 1, 2)
        self.config_frame_layout.addWidget(self.proxy_label, 2, 0)
        ## TODO: Two widgets in the same cell again.
        self.config_frame_layout.addWidget(self.proxy_type, 2, 1)
        self.config_frame_layout.addWidget(self.proxy_combo, 2, 1)
        self.config_frame_layout.addWidget(self.proxy_info_button, 2, 2)
        self.config_frame_layout.setAlignment(Qt.AlignTop)
        self.config_frame_layout.setVerticalSpacing(6)

        self.proxy_ip_label = QLabel()
        self.proxy_ip_edit = QLineEdit()
        self.proxy_port_label = QLabel()
        self.proxy_port_edit = QLineEdit()

        self.proxy_user_label = QLabel()
        self.proxy_user_edit = QLineEdit()
        self.proxy_pwd_label = QLabel()
        self.proxy_pwd_edit = QLineEdit()

        self.prev_button = QPushButton(self.back_icon, '')
        self.prev_button.clicked.connect(self.exit_configuration)

        self.proxy_settings_layout = QGridLayout()  #(self.proxy_frame)
        ## TODO: One-indexing of rows again.
        self.proxy_settings_layout.addWidget(self.proxy_ip_label, 1, 0)
        self.proxy_settings_layout.addWidget(self.proxy_ip_edit, 1, 1)
        self.proxy_settings_layout.addWidget(self.proxy_port_label, 1, 2)
        self.proxy_settings_layout.addWidget(self.proxy_port_edit, 1, 3)
        self.proxy_settings_layout.addWidget(self.proxy_user_label, 2, 0)
        self.proxy_settings_layout.addWidget(self.proxy_user_edit, 2, 1)
        self.proxy_settings_layout.addWidget(self.proxy_pwd_label, 2, 2)
        self.proxy_settings_layout.addWidget(self.proxy_pwd_edit, 2, 3)
        self.proxy_settings_layout.addWidget(self.prev_button, 2, 4)
        self.proxy_settings_layout.setAlignment(Qt.AlignRight)

        self.config_layout = QVBoxLayout(self.config_frame)
        self.config_layout.addLayout(self.config_frame_layout)
        self.config_layout.addLayout(self.proxy_settings_layout)

        self.user_layout.addWidget(self.config_frame)

        self.control_box = QGroupBox()
        ## TODO: restart_button, stop_button, and configure_button aren't
        ## being placed in a layout! They should be added to a layout that is
        ## attached to control_box, not made direct children in this way.
        self.restart_button = QPushButton(self.restart_icon, ' Restart Tor',
                                          self.control_box)
        self.stop_button = QPushButton(self.stop_icon, ' Stop Tor',
                                       self.control_box)
        ## TODO: Redundant connection.
        self.stop_button.clicked.connect(self.stop_tor)
        self.configure_button = QPushButton(self.tool_icon, ' Configure',
                                            self.control_box)

        self.restart_button.clicked.connect(self.restart_tor)
        self.stop_button.clicked.connect(self.stop_tor)
        self.configure_button.clicked.connect(self.configure)

        self.user_layout.addWidget(self.control_box)

        self.tab1_layout.addWidget(self.info_frame)
        self.tab1_layout.addWidget(self.user_frame)

        self.tab2_layout = QVBoxLayout(self.tab2)
        self.view_layout = QHBoxLayout()
        ## TODO: We end up changing the alignment to Qt.AlignTop below.
        self.view_layout.setAlignment(Qt.AlignBottom)

        self.view_frame = QFrame()
        self.view_frame.setMinimumHeight(70)
        ## TODO: Don't directly parent a widget this way, use a layout
        self.files_box = QGroupBox(self.view_frame)
        self.refresh_button = QPushButton(self.refresh_icon, ' Refresh')
        self.view_layout.setAlignment(Qt.AlignTop)
        self.view_layout.addWidget(self.view_frame)
        self.view_layout.addWidget(self.refresh_button)

        self.files_box_layout = QGridLayout(self.files_box)
        ## TODO: Unnecessary widget parenting.
        self.torrc_button = QRadioButton(self.files_box)
        self.log_button = QRadioButton(self.files_box)
        self.journal_button = QRadioButton(self.files_box)
        ## TODO: One-indexing of rows.
        ##
        ## We can't use a QHBoxLayout here because we later use
        ## setVerticalSpacing and setHorizontalSpacing functions.
        self.files_box_layout.addWidget(self.torrc_button, 1, 0)
        self.files_box_layout.addWidget(self.log_button, 1, 1)
        self.files_box_layout.addWidget(self.journal_button, 2, 1)

        self.torrc_button.toggled.connect(self.refresh_logs)
        self.log_button.toggled.connect(self.refresh_logs)
        self.journal_button.toggled.connect(self.refresh_logs)
        self.refresh_button.clicked.connect(self.refresh_logs)

        self.file_browser = QTextBrowser()
        self.file_browser.setLineWrapMode(QTextBrowser.NoWrap)

        self.tab2_layout.addLayout(self.view_layout)
        self.tab2_layout.addWidget(self.file_browser)

        ## TODO: Put this into tab1_layout, putting it directly in the tab
        ## is bad.
        self.custom_bridges_frame = QFrame(self.tab1)
        self.custom_bridges_layout = QVBoxLayout(self.custom_bridges_frame)
        ## TODO: Unnecessary widget parenting.
        self.custom_bridges_help = QLabel(self.custom_bridges_frame)
        self.custom_bridges = QTextEdit(self.custom_bridges_frame)
        self.custom_bridges_layout.addWidget(self.custom_bridges_help)
        self.custom_bridges_layout.addWidget(self.custom_bridges)
        self.custom_bridges.setLineWrapMode(QTextEdit.NoWrap)

        ## TODO: These widgets need better names; they are widgets for
        ## managing custom bridges, not custom widgets.
        ##
        ## TODO: Dangerous layout parenting; this layout gets put into
        ## custom_bridges_layout later, but it's assigned directly to
        ## custom_bridges_frame before that!
        self.custom_buttons = QHBoxLayout(self.custom_bridges_frame)
        self.custom_cancel_button = QPushButton(QtGui.QIcon(
            self.back_icon), 'Cancel', self.custom_bridges_frame)
        self.custom_cancel_button.clicked.connect(self.hide_custom_bridges)
        self.custom_accept_button = QPushButton(QtGui.QIcon(
            self.accept_icon), 'Accept', self.custom_bridges_frame)
        self.custom_accept_button.clicked.connect(self.accept_custom_bridges)
        self.custom_buttons.addWidget(self.custom_cancel_button)
        self.custom_buttons.addWidget(self.custom_accept_button)
        self.custom_buttons.setAlignment(Qt.AlignRight)
        self.custom_bridges_layout.addLayout(self.custom_buttons)

        self.tab1_layout.addWidget(self.custom_bridges_frame)

        self.utils_layout = QVBoxLayout(self.tab3)

        self.onioncircuits_box = QFrame()
        self.onions_layout = QVBoxLayout(self.onioncircuits_box)
        self.onioncircuits_button = QPushButton(self.onions_icon,
                                                ' Onion &Circuits')
        self.onioncircuits_button.clicked.connect(self.onioncircuits)
        self.onions_label = QLabel()
        self.onions_layout.addWidget(self.onioncircuits_button)
        self.onions_layout.addWidget(self.onions_label)

        self.newnym_box = QFrame()
        self.newnym_layout = QVBoxLayout(self.newnym_box)
        self.newnym_button = QPushButton(self.newid_icon, ' Request new Tor circuit ')
        self.newnym_button.clicked.connect(self.newnym)
        self.newnym_label = QLabel()
        self.newnym_layout.addWidget(self.newnym_button)
        self.newnym_layout.addWidget(self.newnym_label)
        ## TODO: Why do we need dummy frames?
        self.dummy1 = QFrame()
        self.dummy2 = QFrame()

        self.utils_layout.addWidget(self.onioncircuits_box)
        self.utils_layout.addWidget(self.newnym_box)
        self.utils_layout.addWidget(self.dummy1)
        self.utils_layout.addWidget(self.dummy2)

        self.newnym_box.setFrameShape(QFrame.Panel | QFrame.Raised)
        self.onioncircuits_box.setFrameShape(QFrame.Panel | QFrame.Raised)

        self.setup_ui()

    def setup_ui(self):
        ## TODO: Tab name changes will hopefully fix these looking
        ## out-of-order.
        self.tabs.addTab(self.tab1, 'Control')
        self.tabs.addTab(self.tab3, 'Utilities')
        self.tabs.addTab(self.tab2, 'Logs')

        self.quit_button.setIconSize(QtCore.QSize(20, 20))

        self.status.setText('Tor status')

        self.tor_message_browser.setFrameShape(QFrame.NoFrame)
        self.tor_message_browser.setMinimumHeight(24)
        self.tor_message_browser.setStyleSheet('background-color:rgba(0, 0, 0, 0)')

        self.bootstrap_progress.setMaximumHeight(15)
        self.bootstrap_progress.setMinimum(0)
        self.bootstrap_progress.setMaximum(100)
        self.bootstrap_progress.hide()

        self.user_frame.setLineWidth(2)
        self.user_frame.setMaximumHeight(175)
        self.user_frame.setMinimumHeight(175)
        self.user_frame.setFrameShape(QFrame.Panel | QFrame.Raised)

        self.config_frame.setTitle('User configuration')

        self.bridges_label.setMaximumWidth(90)
        self.bridges_label.setText('Bridges type :')
        self.bridge_type.setStyleSheet('font:bold')
        self.bridge_type.setMinimumHeight(24)
        self.bridges_combo.hide()
        self.bridge_info_button.setMaximumWidth(20)
        self.bridge_info_button.setFlat(True)
        self.bridge_info_button.hide()
        self.bridge_info_button.setToolTip('Show bridges help')

        self.proxy_label.setText('Proxy type :')
        self.proxy_label.setMaximumWidth(90)
        self.proxy_type.setStyleSheet('font:bold')
        self.proxy_type.setMinimumHeight(24)
        self.proxy_combo.hide()
        self.proxy_info_button.setMaximumWidth(20)
        self.proxy_info_button.setFlat(True)
        self.proxy_info_button.hide()
        self.proxy_info_button.setToolTip('Show proxies help')

        self.proxy_ip_label.setText('Address:')
        self.proxy_ip_label.hide()
        self.proxy_ip_edit.setPlaceholderText('ex : 127.0.0.1')
        self.proxy_ip_edit.hide()
        self.proxy_ip_edit.setEnabled(False)

        self.proxy_port_label.setText('Port:')
        self.proxy_port_label.hide()
        self.proxy_port_edit.setPlaceholderText('1-65535')
        self.proxy_port_edit.hide()
        self.proxy_port_edit.setEnabled(False)

        self.proxy_user_label.setText('User: ')
        self.proxy_user_label.hide()
        self.proxy_user_edit.setPlaceholderText('Optional')
        self.proxy_user_edit.hide()
        self.proxy_user_edit.setEnabled(False)

        self.proxy_pwd_label.setText('Password: ')
        self.proxy_pwd_label.hide()
        self.proxy_pwd_edit.setPlaceholderText('Optional')
        self.proxy_pwd_edit.hide()
        self.proxy_pwd_edit.setEnabled(False)

        self.prev_button.setMaximumWidth(20)
        self.prev_button.setFlat(True)
        self.prev_button.hide()
        self.prev_button.setToolTip('Quit configuration')

        self.control_box.setMinimumWidth(140)
        self.control_box.setMaximumWidth(140)
        self.control_box.setTitle('Control')
        self.restart_button.setIconSize(QtCore.QSize(28, 28))
        self.restart_button.setFlat(True)
        ## TODO: Manual widget placement is dangerous, use layouts instead
        self.restart_button.setGeometry(QtCore.QRect(10, 28, 113, 32))
        self.stop_button.setIconSize(QtCore.QSize(28, 28))
        self.stop_button.setFlat(True)
        ## TODO: Manual widget placement is dangerous, use layouts instead
        self.stop_button.setGeometry(QtCore.QRect(10, 70, 96, 32))
        self.configure_button.setIconSize(QtCore.QSize(28, 28))
        self.configure_button.setFlat(True)
        ## TODO: Manual widget placement is dangerous, use layouts instead
        self.configure_button.setGeometry(QtCore.QRect(10, 110, 102, 32))
        self.configure_button.setDefault(True)

        self.custom_bridges_frame.hide()
        self.custom_cancel_button.setFlat(True)
        self.custom_accept_button.setFlat(True)
        self.custom_bridges_help.setWordWrap(True)
        self.custom_bridges_help.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.custom_bridges_help.setText(info.tcp_custom_bridges_help())

        self.newnym_box.setMaximumHeight(130)
        self.newnym_button.setMaximumWidth(175)
        self.newnym_button.setIconSize(QtCore.QSize(18, 18))
        self.newnym_label.setWordWrap(True)
        self.newnym_label.setTextFormat(Qt.RichText)
        self.newnym_label.setText(info.newnym_text())

        self.onioncircuits_box.setMaximumHeight(80)
        self.onioncircuits_button.setMaximumWidth(120)
        self.onioncircuits_button.setIconSize(QtCore.QSize(20, 20))
        self.onions_label.setWordWrap(True)
        self.onions_label.setText(info.onions_text())

        self.files_box_layout.setVerticalSpacing(0)
        self.files_box_layout.setHorizontalSpacing(20)
        self.files_box_layout.setContentsMargins(6, 0, 6, 0)
        ## TODO: Spaces for spacing is bad. Font changes can mess this up.
        self.files_box.setTitle('  Files            Logs')
        self.torrc_button.setText('&torrc')
        self.log_button.setText('Tor &log')
        self.journal_button.setText('systemd &journal')
        self.log_button.setChecked(True)

        self.refresh_button.setMaximumWidth(70)
        self.refresh_button.setFlat(True)

    def newnym(self):
        ## TODO: Generally better to do imports at the start of the file.
        from stem import Signal
        from stem.control import Controller
        with Controller.from_socket_file('/run/tor/control') as controller:
            controller.authenticate()
            controller.signal(Signal.NEWNYM)
            ## TODO: Do we know that Tor has fully processed the NEWNYM signal
            ## at this point? Do we risk reusing the same circuits after a
            ## restart? Does restarting already trigger the use of new
            ## circuits and so sending NEWNYM is unnecessary?
            self.restart_tor()

    def onioncircuits(self):
        ## TODO: Why not use Popen here to avoid using the shell?
        command = 'onioncircuits &'
        call(command, shell=True)

    def update_bootstrap(self, bootstrap_phase, bootstrap_percent):
        self.bootstrap_progress.show()
        self.bootstrap_progress.setValue(bootstrap_percent)
        self.bootstrap_done = False

        if bootstrap_percent == 100:
            ## TODO: Set the message unconditionally above rather than setting
            ## it in both branches.
            self.message = bootstrap_phase
            self.bootstrap_progress.hide()
            self.restart_button.setEnabled(True)
            self.stop_button.setEnabled(True)
            self.refresh(False)
            self.bootstrap_done = True
        else:
            self.message = bootstrap_phase
            self.tor_status = 'acquiring'
            self.refresh_status()

        if bootstrap_phase == 'no_controller':
            if hasattr(self, 'bootstrap_thread'):
                self.bootstrap_thread.terminate()
            self.tor_status = 'no_controller'
            self.message = info.no_controller()
            self.bootstrap_progress.hide()
            self.restart_button.setEnabled(True)
            self.stop_button.setEnabled(True)
            self.refresh_status()

        elif bootstrap_phase == 'socket_error':
            ## TODO: Do we need to check if we have a bootstrap thread
            ## here too?
            self.bootstrap_thread.terminate()
            self.message = info.socket_error()
            self.bootstrap_progress.hide()
            ## TODO: What does enabling the control box do? Does this enable
            ## all child buttons?
            self.control_box.setEnabled(True)
            self.refresh_status()

        elif bootstrap_phase == 'cookie_authentication_failed':
            ## TODO: Do we need to check if we have a bootstrap thread
            ## here too?
            self.bootstrap_thread.terminate()
            self.message = info.cookie_error()
            self.bootstrap_progress.hide()
            ## TODO: Control box enabling?
            self.control_box.setEnabled(True)
            self.refresh_status()

    def start_bootstrap(self):
        self.bootstrap_thread = tor_bootstrap.TorBootstrap(self)
        self.bootstrap_thread.signal.connect(self.update_bootstrap)
        self.bootstrap_thread.start()

    ## TODO: Slightly weird to be showing some UI elements in a function that
    ## does hiding. Rename the function?
    def hide_custom_bridges(self):
        self.status.show()
        self.tor_message_browser.show()
        self.user_frame.show()
        self.custom_bridges_frame.hide()
        self.exit_configuration()

    ## TODO: This function is similar to one from Anon Connection Wizard. Can
    ## it be deduplicated?
    def check_valid_custom_bridges(self):
        bridges = self.custom_bridges.toPlainText()
        return (bridges.startswith('obfs4')
                or (('.' in bridges) and (':' in bridges)))

    def accept_custom_bridges(self):
        ## TODO: Flip this check around so that we check for the positive case
        ## (bridges are valid) first, then check the negative case.
        if not self.check_valid_custom_bridges():
             self.valid_custom_bridges.setWindowModality(QtCore.Qt.WindowModal)
             self.valid_custom_bridges.exec_()
             return

        else:
            self.hide_custom_bridges()
            self.set_torrc()

    ## TODO: This function is very similar to one from Anon Connection Wizard
    ## and has similar limitations. Fix and deduplicate.
    def valid_ip(self, address):
        import socket
        try:
            socket.gethostbyname(address)
            return True
        except socket.error:
            return False

    ## TODO: This function is similar to one from Anon Connection Wizard,
    ## deduplicate.
    def valid_port(self, port):
        try:
            if 1 <= int(port) <= 65535:
                return True
            else:
                return False
        except (ValueError, TypeError):
            return False

    def check_valid_proxy_settings(self):
        return (self.valid_ip(self.proxy_ip_edit.text()) and
                self.valid_port(self.proxy_port_edit.text()))

    ## TODO: Rename this function, it sometimes hides the widgets it claims
    ## to show.
    def proxy_settings_show(self, proxy):
        if proxy == 'None':
            self.proxy_ip_label.hide()
            self.proxy_ip_edit.hide()
            self.proxy_port_label.hide()
            self.proxy_port_edit.hide()
            self.proxy_user_label.hide()
            self.proxy_user_edit.hide()
            self.proxy_pwd_label.hide()
            self.proxy_pwd_edit.hide()
        ## TODO: This elif is exactly the same as an else.
        elif not proxy == 'None':
            self.proxy_ip_label.show()
            self.proxy_ip_edit.show()
            self.proxy_port_label.show()
            self.proxy_port_edit.show()
            self.proxy_user_label.show()
            self.proxy_user_edit.show()
            self.proxy_pwd_label.show()
            self.proxy_pwd_edit.show()
            ## TODO: This needs some parentheses, since it's unclear how the
            ## logic is split up.
            ##
            ## TODO: Looking at the text in a button does technically work but
            ## feels like a kludge.
            enable_auth = not proxy == 'SOCKS4' and 'Accept' in \
                          self.configure_button.text()
            self.proxy_user_edit.setEnabled(enable_auth)
            self.proxy_pwd_edit.setEnabled(enable_auth)

    def configure(self):
        ## TODO: Looking at the text in a button does technically work but
        ## feels like a kludge.
        if 'Configure' in self.configure_button.text():
            ## TODO: Is all this space necessary? Can we get rid of it?
            self.configure_button.setText(' Accept    ')
            self.configure_button.setIcon(self.accept_icon)
            self.restart_button.setEnabled(False)
            self.stop_button.setEnabled(False)
            self.bridges_combo.show()
            self.proxy_combo.show()
            self.proxy_ip_edit.setEnabled(True)
            self.proxy_port_edit.setEnabled(True)
            self.proxy_user_edit.setEnabled(True)
            self.proxy_pwd_edit.setEnabled(True)
            ## TODO: We change proxy_combo's index and call
            ## proxy_settings_show again later, can we drop this call?
            self.proxy_settings_show(self.proxy_combo.currentText())
            self.bridge_info_button.show()
            self.proxy_info_button.show()
            self.prev_button.show()

            bridge = self.bridge_type.text()
            index = self.bridges_combo.findText(bridge, QtCore.Qt.MatchFixedString)
            self.bridges_combo.setCurrentIndex(index)

            proxy = self.proxy_type.text()
            index = self.proxy_combo.findText(proxy, QtCore.Qt.MatchFixedString)
            self.proxy_combo.setCurrentIndex(index)
            self.proxy_settings_show(proxy)

        elif 'Accept' in self.configure_button.text():
            bridge = self.bridges_combo.currentText()
            if self.bridges_combo.currentText() in self.default_bridges:
                self.use_default_bridges = True
                self.use_custom_bridges = False

            elif  self.bridges_combo.currentText() == 'Custom bridges':
                self.status.hide()
                self.tor_message_browser.hide()
                self.user_frame.hide()

                ## Retrieve custom bridges
                ## TODO: Catch exceptions here!
                ##
                ## TODO: This code is mostly a copy from Anon Connection
                ## Wizard and has the same issues as the corresponding code.
                ## Fix and deduplicate.
                if os.path.exists(self.torrc_file_path):
                    ## TODO: Specify an encoding explicitly.
                    with open(self.torrc_file_path, 'r') as f:
                        if '# Custom' in f.read():
                            self.custom_bridges.clear()
                            f.seek(0)
                            lines = f.readlines()
                            for line in lines:
                                if line.startswith('Bridge'):
                                    line = line.strip('Bridge' '\n')
                                    self.custom_bridges.append(line)
                    f.close()
                    self.custom_bridges.moveCursor(QtGui.QTextCursor.Start)

                self.custom_bridges_frame.show()
                self.use_custom_bridges = True
                self.use_default_bridges = False

            elif self.bridges_combo.currentText() == 'Disable network':
                tor_status.set_disabled()
                self.exit_configuration()

            elif self.bridges_combo.currentText() == 'Enable network':
                tor_status.set_enabled()
                self.restart_tor()
                self.exit_configuration()

            if not self.proxy_combo.currentText() == 'None':
                if self.check_valid_proxy_settings():
                    self.use_proxy = True
                else:
                    self.valid_proxy.setWindowModality(QtCore.Qt.WindowModal)
                    self.valid_proxy.exec_()
                    return

            else:
                self.use_proxy = False

            tor_is_enabled = tor_status.tor_status() == 'tor_enabled'
            if not tor_is_enabled:
                self.refresh(True)
                self.restart_button.setEnabled(False)
            if not self.use_custom_bridges and tor_is_enabled:
                self.set_torrc()

    ## TODO: This function is very similar to Anon Connection Wizard's
    ## 'write_torrc' and has some of the same issues. Fix and deduplicate.
    def set_torrc(self):
        args = []

        if self.use_default_bridges:
            args.append(self.bridges_combo.currentText().split()[0])
        else:
            args.append('None')

        if self.use_custom_bridges:
            args.append(self.custom_bridges.toPlainText())
        else:
            args.append('None')

        if self.use_proxy:
            args.append(self.proxy_combo.currentText())
            args.append(self.proxy_ip_edit.text())
            args.append(self.proxy_port_edit.text())
            if not self.proxy_user_edit.text() == 'None':
                args.append(self.proxy_user_edit.text())
            else:
                args.append('')
            if not self.proxy_pwd_edit.text() == 'None':
                args.append(self.proxy_pwd_edit.text())
            else:
                args.append('')
        else:
            args.append('None')

        ## TODO: Manually validate that the args passed here make sense.
        torrc_gen.gen_torrc(args)
        self.restart_tor()
        self.exit_configuration()

    def exit_configuration(self):
        ## TODO: Can we get rid of excess space here?
        self.configure_button.setText(' Configure')
        self.configure_button.setIcon(self.tool_icon)
        self.prev_button.hide()
        self.restart_button.setEnabled(True)
        self.stop_button.setEnabled(True)
        self.bridges_combo.hide()
        self.proxy_combo.hide()
        self.bridge_info_button.hide()
        self.proxy_info_button.hide()
        self.proxy_settings_show(self.proxy_type.text())
        self.proxy_ip_edit.setEnabled(False)
        self.proxy_port_edit.setEnabled(False)
        self.proxy_user_edit.setEnabled(False)
        self.proxy_pwd_edit.setEnabled(False)

    def refresh_status(self):
        self.tor_message_browser.setText(self.message)
        color = self.tor_status_color[self.tor_status_list.index(
            self.tor_status)]
        self.status.setStyleSheet('background-color:%s; color:white; \
                                  font:bold' % color)

    def refresh_logs(self):
        for button in self.files_box.findChildren(QRadioButton):
            if button.isChecked():
                if button.text() == self.button_name[0]:
                    p = Popen(self.journal_command, stdout=PIPE, stderr=PIPE)
                    stdout, stderr = p.communicate()
                    text = stdout.decode()

                # Get n last lines from Tor log, HTML format for highlighting
                # warnings and errors, write to file for text browser.
                elif button.text() == self.button_name[1]:
                    if os.path.exists(self.tor_log):
                        ## TODO: Use the subprocess module for this and
                        ## explicitly specify an encoding. Also, use an
                        ## f-string here and everywhere else that we're using
                        ## '%' syntax.
                        lines = os.popen('tail -n 3000 %s' % self.tor_log).read()
                        lines = lines.split('\n')
                        ## TODO: Using a file fr this is wasteful. There are
                        ## in-memory streams in Python, but I think we could
                        ## just append to a string and get acceptable results.
                        with open(self.tor_log_html, 'w') as fw:
                            for line in lines:
                                ## TODO: Why do we append this newline only to
                                ## replace it later? We could append the
                                ## desired terminator later on instead.
                                line = line + '\n'
                                ## TODO: Is the detailed timestamp enough
                                ## clutter that we really need to do this?
                                ## Also, a regex replace should not be used
                                ## for this, it's prone to replacing more than
                                ## it should.
                                line = re.sub(line[12:19], '...', line)
                                line = line.replace('[warn]', self.warn_style)
                                line = line.replace('[error]', self.error_style)
                                if '[warn]' in line or '[error]' in line:
                                    line = line.replace('\n', '</span><br>')
                                else:
                                    line = line.replace('\n', '<br>')
                                fw.write(line)

                        with open(self.tor_log_html, 'r') as f:
                            text = f.read()

                    else:
                        text = 'Something is wrong: directory /run/tor does not exists. Try to restart Tor.'

                elif button.text() == self.button_name[2]:
                    ## TODO: Use Path.read_text() here, and specify an
                    ## encoding.
                    with open(torrc_gen.torrc_path()) as f:
                        text = f.read()

                self.file_browser.setText(text)
                self.file_browser.moveCursor(QtGui.QTextCursor.End)

    def refresh_user_configuration(self):
        args = torrc_gen.parse_torrc()

        self.bridge_type.setText(args[0])
        index = self.bridges_combo.findText(args[0])
        self.bridges_combo.setCurrentIndex(index)

        if self.bridge_type in self.default_bridges:
            self.use_default_bridges = True

        elif self.bridge_type == 'Custom bridges':
            self.use_custom_bridges = True

        self.proxy_type.setText(args[1])
        if not self.proxy_type == 'None':
            self.use_proxy = True
            index = self.proxy_combo.findText(args[1])
            self.proxy_combo.setCurrentIndex(index)
            ## TODO: Redundant if statement, we already know args[1] !=
            ## 'None'.
            if not args[1] == 'None':
                self.proxy_ip_edit.setText(args[2])
                self.proxy_port_edit.setText(args[3])
                self.proxy_user_edit.setText(args[4])
                self.proxy_pwd_edit.setText(args[5])
        else:
            self.use_proxy = False

    def refresh(self, bootstrap):
        ## get status
        tor_is_enabled = tor_status.tor_status() == 'tor_enabled'
        tor_is_running = os.path.exists(self.tor_running_path)

        if tor_is_enabled and tor_is_running:
            self.tor_status = 'running'
            tor_state = True
            ## when refresh is called from update_bootstrap, the thread
            ## would be destroyed while running, crashing the program.
            if bootstrap:
                self.start_bootstrap()

        else:
            ## TODO: Refactor the logic here, it's redundant in areas and hard
            ## to follow.
            if not tor_is_running:
                self.tor_status = 'stopped'
                tor_state = False
                self.bridges_combo.removeItem(8)
                self.bridges_combo.addItem('Disable network')

            if not tor_is_enabled:
                if tor_is_running:
                    self.tor_status = 'disabled-running'
                    tor_state = True
                    self.bridges_combo.removeItem(8)
                    self.bridges_combo.addItem('Enable network')


                elif not tor_is_running:
                    self.tor_status = 'disabled'
                    tor_state = False
                    self.bridges_combo.removeItem(8)
                    self.bridges_combo.addItem('Enable network')

            self.message = self.tor_message[self.tor_status_list.index(
                self.tor_status)]

        self.newnym_button.setEnabled(tor_state)

        self.refresh_status()
        self.refresh_user_configuration()
        self.refresh_logs()

    def restart_tor(self):
        if not self.bootstrap_done:
            self.bootstrap_thread.terminate()
        ## if running restart tor directly stem returns
        ## bootstrap_percent 100 or a socket error, randomly.
        self.stop_tor()
        self.restart_button.setEnabled(False)

        restart_command = 'leaprun acw-tor-control-restart'
        p = Popen(restart_command, shell=True)
        self.start_bootstrap()

    def stop_tor(self):
        self.restart_button.setEnabled(True)
        if not self.bootstrap_done:
            self.bootstrap_progress.hide()
            self.bootstrap_thread.terminate()
        stop_command = 'leaprun acw-tor-control-stop'
        p = Popen(stop_command, shell=True)
        p.wait()
        self.refresh(True)

    def quit(self):
        if not self.bootstrap_done:
            self.bootstrap_thread.terminate()
        self.accept()


def signal_handler(sig, frame):
    sys.exit(128 + sig)


def main():
    if os.geteuid() == 0:
        print('tor_control_panel.py: ERROR: Do not run with sudo / as root!')
        sys.exit(1)

    app = QApplication(sys.argv)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    timer = QtCore.QTimer()
    timer.start(500)
    timer.timeout.connect(lambda: None)

    tor_controller = TorControlPanel()
    tor_controller.refresh(True)
    tor_controller.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
