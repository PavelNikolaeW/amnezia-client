import QtQuick
import QtQuick.Layouts

import "../Components"
import "../Controls2"

PageType {
    FlickableType {
        anchors.top: parent.top
        contentHeight: content.implicitHeight + 24 + PageController.safeAreaBottomMargin

        ColumnLayout {
            id: content
            width: parent.width
            spacing: 12

            NavigationBarType {
                Layout.fillWidth: true
                title: qsTr("Мои устройства")
            }

            HomeDevicesPanel {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                Layout.preferredWidth: 0
                Layout.leftMargin: 16
                Layout.rightMargin: 16
            }
        }
    }
}
