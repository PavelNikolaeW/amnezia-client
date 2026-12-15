import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import Style 1.0

import "Components"
import "Controls2"
import "Controls2/TextTypes"

ApplicationWindow {
    width: 480
    height: 740
    minimumWidth: 360
    minimumHeight: 480
    visible: true
    color: AmneziaStyle.color.bgBase
    title: qsTr("AmneziaVPN Home · Мои устройства")

    FlickableType {
        anchors.top: parent.top
        contentHeight: content.implicitHeight + 48

        ColumnLayout {
            id: content
            x: 24
            y: 24
            width: parent.width - 48
            spacing: 20

            H2TextType {
                Layout.fillWidth: true
                text: qsTr("Мои устройства")
            }

            HomeDevicesPanel {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                Layout.preferredWidth: 0
            }
        }
    }
}
