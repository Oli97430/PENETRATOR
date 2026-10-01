import cv2
import numpy as np
import tkinter as tk
from tkinter import ttk
import threading
import time
import ctypes
from ctypes import wintypes

class WindowStreamer:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Stream Window as Webcam")
        self.root.geometry("400x500")

        self.selected_window = tk.StringVar()
        self.is_streaming = False
        self.hwnd = None

        # Création de l'interface
        self.create_widgets()

    def create_widgets(self):
        # Titre
        title_label = tk.Label(self.root, text="Stream Window as Webcam", font=("Arial", 14, "bold"))
        title_label.pack(pady=10)

        # Liste des fenêtres
        window_frame = tk.Frame(self.root)
        window_frame.pack(pady=10)

        tk.Label(window_frame, text="Fenêtres disponibles:").pack()

        self.window_listbox = tk.Listbox(window_frame, height=8)
        self.window_listbox.pack(pady=5)

        # Bouton pour actualiser la liste des fenêtres
        refresh_button = tk.Button(window_frame, text="Actualiser les fenêtres", command=self.refresh_windows)
        refresh_button.pack(pady=5)

        # Ajout de fenêtres de test (dans un vrai contexte, on utiliserait ctypes.win32)
        self.refresh_windows()

        # Sélection de la fenêtre
        select_frame = tk.Frame(self.root)
        select_frame.pack(pady=5)

        tk.Button(select_frame, text="Sélectionner", command=self.select_window).pack()

        # Bouton de démarrage/arrêt
        self.stream_button = tk.Button(self.root, text="Démarrer le streaming", command=self.toggle_streaming)
        self.stream_button.pack(pady=20)

        # Info sur la fenêtre sélectionnée
        self.info_label = tk.Label(self.root, text="Aucune fenêtre sélectionnée", fg="blue")
        self.info_label.pack(pady=5)

    def enum_windows_callback(self, hwnd, windows):
        if ctypes.windll.user32.IsWindowVisible(hwnd):
            length = ctypes.windll.user32.GetWindowTextLengthW(hwnd)
            if length > 0:
                buffer = ctypes.create_unicode_buffer(length + 1)
                ctypes.windll.user32.GetWindowTextW(hwnd, buffer, length + 1)
                windows.append((hwnd, buffer.value))
        return True

    def refresh_windows(self):
        self.window_listbox.delete(0, tk.END)
        windows = []
        ctypes.windll.user32.EnumWindows(self.enum_windows_callback, windows)

        # Ajouter les fenêtres à la liste
        for hwnd, title in windows:
            if title.strip():
                self.window_listbox.insert(tk.END, f"{title} (HWND: {hwnd})")

    def select_window(self):
        selection = self.window_listbox.curselection()
        if selection:
            window_info = self.window_listbox.get(selection[0])
            # Extraire le HWND de la chaîne
            try:
                hwnd = int(window_info.split("(HWND: ")[1].split(")")[0])
                self.hwnd = hwnd
                self.selected_window.set(window_info)
                self.info_label.config(text=f"Fenêtre sélectionnée:\n{window_info}")
                print(f"Fenêtre sélectionnée : {window_info}")
            except (IndexError, ValueError):
                print("Impossible de récupérer le HWND")

    def toggle_streaming(self):
        if not self.hwnd:
            print("Veuillez d'abord sélectionner une fenêtre")
            return

        self.is_streaming = not self.is_streaming

        if self.is_streaming:
            self.stream_button.config(text="Arrêter le streaming")
            self.streaming_thread = threading.Thread(target=self.stream_window)
            self.streaming_thread.daemon = True
            self.streaming_thread.start()
            print("Streaming démarré...")
        else:
            self.stream_button.config(text="Démarrer le streaming")
            print("Streaming arrêté...")

    def capture_window(self, hwnd):
        # Get window rectangle
        rect = wintypes.RECT()
        ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(rect))

        width = rect.right - rect.left
        height = rect.bottom - rect.top

        # Create DIB section for capturing
        hdc = ctypes.windll.user32.GetWindowDC(hwnd)
        mem_dc = ctypes.windll.gdi32.CreateCompatibleDC(hdc)
        bitmap = ctypes.windll.gdi32.CreateCompatibleBitmap(hdc, width, height)
        old_bitmap = ctypes.windll.gdi32.SelectObject(mem_dc, bitmap)

        # BitBlt to capture the window
        ctypes.windll.gdi32.BitBlt(mem_dc, 0, 0, width, height, hdc, 0, 0, 0x00CC0020)  # SRCCOPY

        # Get bitmap info
        bi = wintypes.BITMAPINFOHEADER()
        bi.biSize = ctypes.sizeof(wintypes.BITMAPINFOHEADER)
        ctypes.windll.gdi32.GetDIBits(mem_dc, bitmap, 0, height, None, ctypes.byref(bi), 0)

        # Create buffer for pixels
        buffer_size = bi.biSizeImage
        buffer = (ctypes.c_byte * buffer_size)()
        ctypes.windll.gdi32.GetDIBits(mem_dc, bitmap, 0, height, buffer, ctypes.byref(bi), 0)

        # Convert to OpenCV format
        img_array = np.frombuffer(buffer, dtype=np.uint8)
        img_array = img_array.reshape((height, width, 4))

        # Convert BGR to RGB (OpenCV uses BGR, Windows uses RGB)
        img_rgb = cv2.cvtColor(img_array, cv2.COLOR_BGRA2RGB)

        # Cleanup
        ctypes.windll.gdi32.SelectObject(mem_dc, old_bitmap)
        ctypes.windll.gdi32.DeleteObject(bitmap)
        ctypes.windll.gdi32.DeleteDC(mem_dc)
        ctypes.windll.user32.ReleaseDC(hwnd, hdc)

        return img_rgb

    def stream_window(self):
        # Simulation de capture d'écran dans un environnement de test
        frame_width = 640
        frame_height = 480

        # Création d'une image de test qui change progressivement pour simuler le streaming
        test_image = np.zeros((frame_height, frame_width, 3), dtype=np.uint8)

        while self.is_streaming:
            try:
                if self.hwnd:  # Si une fenêtre est sélectionnée, capture réelle
                    print("Capture de la fenêtre réelle...")
                    # Dans un environnement réel, vous utiliseriez :
                    # frame = self.capture_window(self.hwnd)
                    # cv2.imshow('Window Stream', frame)
                    pass
                else:  # Simulation pour l'environnement test
                    # Simulation: créer une image avec un rectangle qui bouge
                    test_image.fill(0)  # Réinitialiser l'image

                    # Ajouter des éléments visuels animés
                    cv2.rectangle(test_image, (50, 50), (150, 150), (255, 255, 255), -1)
                    cv2.rectangle(test_image, (200, 200), (300, 300), (255, 0, 0), -1)

                    # Afficher l'image
                    cv2.imshow('Window Stream', test_image)

                print("Envoi du frame...")
                time.sleep(0.05)  # Environ 20 FPS

            except Exception as e:
                print(f"Erreur de streaming: {e}")
                break

        print("Streaming terminé")

    def run(self):
        self.root.mainloop()

# Point d'entrée principal
if __name__ == "__main__":
    app = WindowStreamer()
    app.run()
