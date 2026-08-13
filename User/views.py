from django.shortcuts import render,redirect
from django.contrib.auth.models import User,auth
from django.contrib import messages
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from PIL import ImageTk, Image
import cv2
import numpy as np
from .models import ImageEncryptionDecryption,Encryption,Decryption

# Create the main window
window = tk.Tk()
window.geometry("1000x700")
window.title("Image Encryption Decryption")
window.configure(bg="#F7E8C8")

# Define global variables
global count, emig, key, image_encrypted, encryption_state
frp = []
tname = []
con = 1
bright = 0
panelB = None
panelA = None
key = None
image_encrypted = None
encryption_state = None  # Track the encryption state

    
# Create your views here.
def index(request):
    return render(request,"index.html")

def about(request):
    return render(request,"about.html")

def register(request):
    if request.method=="POST":
        fname=request.POST['fname']
        lname=request.POST['lname']
        uname=request.POST['uname']
        email=request.POST['email']
        psw=request.POST['psw']
        psw1=request.POST['psw1']
        if psw==psw1:
            if User.objects.filter(username=uname).exists():
                messages.info(request,"Username Exists")
                return render(request,"register.html")
            elif User.objects.filter(email=email).exists():
                messages.info(request,"Email Exists")
                return render(request,"register.html")
            else:
                user=User.objects.create_user(first_name=fname,
                last_name=lname,username=uname,email=email,
                password=psw)
                return redirect('login')
        else:
            messages.info(request,"Password not matching")
            return render(request,"register.html")
    return render(request,"register.html")

def login(request):
    if request.method=="POST":
        uname=request.POST['uname']
        psw=request.POST['psw']
        user=auth.authenticate(username=uname,password=psw)
        if user is not None:
            auth.login(request,user)
            return redirect('data')
        else:
            messages.info(request,"Invalid Credentials")
            return render(request,"login.html")
    return render(request,"login.html")

def data(request):
    # Function to get the path of the selected image
    def getpath(path):
        a = path.split('/')
        fname = a[-1]
        l = len(fname)
        location = path[:-l]
        print(a, fname, location)
        return location

    # Function to get the folder name from the selected image path
    def getfoldername(path):
        a = path.split('/')
        name = a[-1]
        return name

    # Function to get the file name of the selected image
    def getfilename(path):
        a = path.split('/')
        fname = a[-1]
        a = fname.split('.')
        a = a[0]
        return a

    # Function to open the image file
    def openfilename():
        filename = filedialog.askopenfilename(title='"pen')
        return filename

    # Function to open the selected image
    def open_img():
        global x, panelA, panelB, chooseb, saveb
        global count, eimg, location, filename
        count = 0
        x = openfilename()
        img = Image.open(x)
        eimg = img
        img = ImageTk.PhotoImage(img)
        temp = x
        location = getpath(temp)
        filename = getfilename(temp)
        
        if panelA is None or panelB is None:
            panelA = tk.Label(image=img, bg="#F7E8C8")
            panelA.image = img
            panelA.place(relx=0.25, rely=0.5, anchor="center")
            
            panelB = tk.Label(image=img, bg="#F7E8C8")
            panelB.image = img
            panelB.place(relx=0.75, rely=0.5, anchor="center")
        else:
            panelA.configure(image=img)
            panelB.configure(image=img)
            panelA.image = img
            panelB.image = img

        chooseb.lift()
        saveb.lift()

    # Function to encrypt the image
    def en_fun():
        global x, image_encrypted, key, encryption_state
        image_input = cv2.imread(x, 0)
        (x1, y) = image_input.shape
        image_input = image_input.astype(float) / 255.0

        mu, sigma = 0, 0.1  # mean and standard deviation
        key = np.random.normal(mu, sigma, (x1, y)) + np.finfo(float).eps
        image_encrypted = image_input / key
        cv2.imwrite(r'image_encrypted.jpg', image_encrypted * 255)  # Save the encrypted image
        encryption_state = 'encrypted'  # Update the encryption state
        imge = Image.open(r'image_encrypted.jpg')
        
        imge = ImageTk.PhotoImage(imge)
        panelB.configure(image=imge)
        panelB.image = imge

    # Function to decrypt the image
    def de_fun():
        global image_encrypted, key, encryption_state
        if key is None:
            key_file = filedialog.askopenfilename(title="Select Key File", filetypes=[("NumPy array files", "*.npy")])
            if key_file:
                key = np.load(key_file)
            else:
                messagebox.showerror("Error", "No decryption key selected.")
                return
        
        if image_encrypted is None:
            messagebox.showerror("Error", "No encrypted image found.")
            return
        
        image_output = image_encrypted * key
        image_output *= 255.0
        cv2.imwrite('image_output.jpg', image_output)
        encryption_state = 'decrypted'  # Update the encryption state

        imgd = Image.open('image_output.jpg')
        imgd = ImageTk.PhotoImage(imgd)
        panelB.configure(image=imgd)
        panelB.image = imgd
        messagebox.showinfo("Decrypt Status", "Image decrypted successfully.")
    
    # Function to reset the edited image to the original one
    def reset():
        image = cv2.imread(x)[:, :, ::-1]
        global count, eimg
        count = 6
        global o6
        o6 = image
        image = Image.fromarray(o6)
        eimg = image
        image = ImageTk.PhotoImage(image)
        panelB.configure(image=image)
        panelB.image = image
        messagebox.showinfo("Success", "Image reset to original format!")

    # Function to save the encrypted image or decrypted image based on the current state
    def save_img():
        global image_encrypted, key, x, encryption_state
        if image_encrypted is None:
            messagebox.showerror("Error", "No image found.")
            return

        if encryption_state == 'encrypted':
            filename = filedialog.asksaveasfile(mode='w', defaultextension=".jpg")
            if not filename:
                return
            cv2.imwrite(filename.name, image_encrypted * 255)
            import os
 
            file_path = filename.name  # file path
            
            # using basename function from os 
            # module to print file name
            file_name = os.path.basename(file_path)
            
            print(file_name)
            e=Encryption.objects.create(Encrypted_Image=file_name)
            e.save()
            messagebox.showinfo("Success", "Encrypted Image Saved Successfully!")

        elif encryption_state == 'decrypted':
            filename = filedialog.asksaveasfile(mode='w', defaultextension=".jpg")
            if not filename:
                return
            # Load the decrypted image
            image_decrypted = cv2.imread('image_output.jpg', cv2.IMREAD_COLOR)
            # Convert the image to RGB format (OpenCV reads images in BGR format)
            image_decrypted = cv2.cvtColor(image_decrypted, cv2.COLOR_BGR2RGB)
            cv2.imwrite(filename.name, image_decrypted)
            import os
 
            file_path = filename.name  # file path
            
            # using basename function from os 
            # module to print file name
            file_name = os.path.basename(file_path)
            
            print(file_name)
            e=Decryption.objects.create(Decrypted_Image=file_name)
            e.save()
            
            messagebox.showinfo("Success", "Decrypted Image Saved Successfully!")
        print(filename.name)
    
    # Top label
    start1 = tk.Label(text="Mask on Mask off\nImage Encryption Decryption", font=("Arial", 40), fg="#000000", bg="#F7E8C8")
    start1.place(relx=0.5, rely=0.1, anchor="center")

    # Original image label
    start1 = tk.Label(text="Original\nImage", font=("Arial", 30), fg="#000000", bg="#F7E8C8")
    start1.place(relx=0.25, rely=0.5, anchor="center")

    # Encrypted/Decrypted image label
    start1 = tk.Label(text="Encrypted\nDecrypted\nImage", font=("Arial", 30), fg="#000000", bg="#F7E8C8")
    start1.place(relx=0.75, rely=0.5, anchor="center")

    # Choose button
    chooseb = tk.Button(window, text="Choose", command=open_img, font=("Arial", 20), bg="#000000", fg="white", borderwidth=3,relief="raised")
    chooseb.place(relx=0.25, rely=0.3, anchor="center")

    # Save button
    saveb = tk.Button(window, text="Save", command=save_img, font=("Arial", 20), bg="#7DDA58", fg="black", borderwidth=3,relief="raised")
    saveb.place(relx=0.75, rely=0.3, anchor="center")

    # Encrypt button
    enb = tk.Button(window, text="Encrypt", command=en_fun, font=("Arial", 20), bg="#FF5733", fg="white", borderwidth=3,relief="raised")
    enb.place(relx=0.25, rely=0.90, anchor="center")

    # Decrypt button
    deb = tk.Button(window, text="Decrypt", command=de_fun, font=("Arial", 20), bg="#FF5733", fg="white", borderwidth=3,relief="raised")
    deb.place(relx=0.50, rely=0.90, anchor="center")

    # Reset button
    resetb = tk.Button(window, text="Reset", command=reset, font=("Arial", 20), bg="#FF5733", fg="white", borderwidth=3, relief="raised")
    resetb.place(relx=0.75, rely=0.90, anchor="center")

    # Function to exit the application
    def exit_win():
        if messagebox.askokcancel("Exit", "Do you want to exit?"):
            window.destroy()

    # Exit button
    exitb = tk.Button(window, text="EXIT", command=exit_win, font=("Arial", 20), bg="red", fg="black", borderwidth=3,
                relief="raised")
    exitb.place(relx=0.93, rely=0.07, anchor="center")

    # Load and display the logo
    logo_img = Image.open(r"static/logo_type_2.png")
    logo_img = logo_img.resize((200,200), Image.BICUBIC)  # Resize the logo as needed
    logo_img = ImageTk.PhotoImage(logo_img)
    logo_label = tk.Label(window, image=logo_img, bg="#F7E8C8")
    logo_label.image = logo_img
    logo_label.place(relx=0.07, rely=0.09, anchor="center")

    # Define the protocol for window closure
    window.protocol("WM_DELETE_WINDOW", exit_win)

    # Start the main event loop
    window.mainloop()
    return render(request,"data.html")

def logout(request):
    auth.logout(request)
    return redirect('/')
